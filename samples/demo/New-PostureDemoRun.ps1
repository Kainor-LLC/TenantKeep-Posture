#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Writes a complete run folder for Fernquill Engineering, a made-up tenant, for screenshots, demos and the end-to-end
    test. Every name, address, id and number is invented; nothing comes from a real tenant.
.DESCRIPTION
    A cloud-only organisation of about 400 people on Microsoft 365 E5 with a Copilot pilot: Intune and Defender on
    Windows, macOS and phones, Exchange Online with Defender for Office 365, SharePoint and Teams, Purview labels and
    DLP. The posture is a believable mix: most of the basics in place, a few real gaps. Azure and Active Directory are
    not part of it (the run says so), so those areas read as not collected.

    With -Hybrid it is the same organisation synced from an Active Directory domain, corp.fernquill.example, by
    Microsoft Entra Connect: every JSON file the Windows AD collector writes (collectors/windows/Get-ADBaseline.ps1),
    brought in as Import-PostureEvidence brings them, a profile that says the tenant syncs, and the workforce synced
    from the domain. The cloud side is otherwise the same, so a check outside the hybrid domain answers as it does without it.

    The values are fixed (a seeded random generator), so the same report comes out every time, with one exception
    that follows the clock: the Windows feature update profile's end of support is set three years after the run
    date, or after today when that is later, so that EP-014, which judges it against the time of the evaluation,
    never goes stale. The domain is
    fernquill.example, reserved for examples; fernquilldemo.onmicrosoft.com was checked unregistered on 2026-11-20.
    The Conditional Access policies are the anonymized sample in samples/ca-snapshot, renamed to this tenant.
.PARAMETER Path
    The run folder to write. Created; an existing folder must be empty unless -Force.
.PARAMETER Client
    The client folder to write beside it (profile.json and exceptions.json, as Start-PostureRun's wizard and
    Add-PostureException leave them). Default: client/ inside the run folder.
.PARAMETER AsOf
    The run's date. Sign-ins, expiry dates and ages are relative to it. Default: now, to the minute, in UTC. The
    checks count days from the clock, so a demo dated from a fixed day loses findings as its dates leave their windows
    (a Message Center post falls due, a test date grows old, the accepted risk expires); dated from the day it is
    built, it shows the same findings whenever it is built. A demo dated earlier, as the Trend picture's is, is
    judged from today all the same. One value follows the clock whatever this is: the feature update profile's end of
    support is three years after the later of this date and today, so EP-014 never goes stale.
.PARAMETER Hybrid
    Writes the hybrid half too: the Active Directory domain and the sync. Without it the tenant is cloud-only.
.EXAMPLE
    ./samples/demo/New-PostureDemoRun.ps1 -Path ./out/demo/fernquill
    Invoke-PostureChecks -Evidence ./out/demo/fernquill/evidence -OutputPath ./out/demo/fernquill/logs
    New-PostureReport -Evidence ./out/demo/fernquill -Client ./out/demo/fernquill/client
.EXAMPLE
    ./samples/demo/New-PostureDemoRun.ps1 -Path ./out/demo/fernquill-hybrid -Hybrid
    The same tenant synced from Active Directory, for the hybrid checks and the fixtures that read the domain.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Path,
    [string] $Client,
    [datetime] $AsOf,
    [switch] $Hybrid,
    [switch] $Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $PSBoundParameters.ContainsKey('AsOf')) { $now = [datetime]::UtcNow; $AsOf = [datetime]::new($now.Ticks - ($now.Ticks % [timespan]::TicksPerMinute), [System.DateTimeKind]::Utc) }
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
if ((Test-Path -LiteralPath $root) -and @(Get-ChildItem -LiteralPath $root -Force).Count -and -not $Force) { throw "$root is not empty. Pass -Force to write over it." }
$ev = Join-Path $root 'evidence'
$clientPath = $(if ($Client) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Client) } else { Join-Path $root 'client' })
foreach ($p in $ev, (Join-Path $root 'logs'), (Join-Path $root 'errors'), $clientPath) { New-Item -ItemType Directory -Path $p -Force | Out-Null }

$tenantId = '0d3e0f9a-7c41-4b6e-9a2d-5f0e1c7b3a01'
$domain = 'fernquill.example'
$initial = 'fernquilldemo.onmicrosoft.com'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$written = [System.Collections.Generic.List[string]]::new()
$rnd = [System.Random]::new(20261116)
function Write-Demo([string] $Name, $Data) {
    [System.IO.File]::WriteAllText((Join-Path $ev "$Name.json"), (ConvertTo-Json -InputObject $Data -Depth 20), $utf8)
    $written.Add("$Name.json")
}
function Get-DemoDate([double] $DaysAgo) { $AsOf.AddDays(-$DaysAgo).ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Get-DemoId([string] $Prefix, [int] $N) { '{0}-{1:x4}-4{2:x3}-8{3:x3}-{4:x12}' -f $Prefix, ($N % 65536), ($N % 4096), (($N * 7) % 4096), ($N * 2654435761 % 281474976710656) }
function Test-DemoChance([double] $P) { $rnd.NextDouble() -lt $P }
function Get-DemoPick([object[]] $From) { $From[$rnd.Next($From.Count)] }

# --- Organisation, domains, licences ---------------------------------------------------------------------------------
Write-Demo '01-organization' @{
    id = $tenantId; displayName = 'Fernquill Engineering'; countryLetterCode = 'US'; tenantType = 'AAD'; createdDateTime = '2019-03-04T15:20:00Z'
    onPremisesSyncEnabled = $(if ($Hybrid) { $true } else { $null }); onPremisesLastSyncDateTime = $(if ($Hybrid) { Get-DemoDate 0.02 } else { $null })
    verifiedDomains = @(@{ name = $domain; type = 'Managed'; capabilities = 'Email, OfficeCommunicationsOnline'; isDefault = $true; isInitial = $false }, @{ name = $initial; type = 'Managed'; capabilities = 'Email, OfficeCommunicationsOnline'; isDefault = $false; isInitial = $true })
}
Write-Demo '01-domains' @(
    @{ Id = $domain; IsDefault = $true; IsInitial = $false; IsRoot = $true; IsVerified = $true; AuthenticationType = 'Managed'; SupportedServices = @('Email', 'OfficeCommunicationsOnline'); PasswordValidityPeriodInDays = 2147483647 }
    @{ Id = $initial; IsDefault = $false; IsInitial = $true; IsRoot = $true; IsVerified = $true; AuthenticationType = 'Managed'; SupportedServices = @('Email', 'OfficeCommunicationsOnline'); PasswordValidityPeriodInDays = 2147483647 }
)
$sku = { param([string] $Part, [int] $Enabled, [int] $Used, [int] $N, [object[]] $Plans = @()) @{ id = Get-DemoId '5c0e0000' $N; skuId = Get-DemoId '6d1f0000' $N; skuPartNumber = $Part; appliesTo = 'User'; capabilityStatus = 'Enabled'; consumedUnits = $Used; prepaidUnits = @{ enabled = $Enabled; suspended = 0; warning = 0; lockedOut = 0 }; servicePlans = @($Plans) } }
# Microsoft 365 E5 lists its plans; only those a reader looks for are written, with Graph's ids: the two the email
# checks read by id (EM-043 counts the Exchange plan's seats, EM-044 reads outbound mail where Defender for Office
# 365 Plan 2 is held), and Entra ID P2, which a reader of the plan names looks for (the P2 id from Microsoft's
# licensing service plan reference, verify), and Endpoint Privilege Management, by its name (EP-050; its id is verify).
$plan = { param([string] $Id, [string] $Name) @{ servicePlanId = $Id; servicePlanName = $Name; provisioningStatus = 'Success'; appliesTo = 'User' } }
$e5Plans = @((& $plan 'efb87545-963c-4e0d-99df-69c6916d9eb0' 'EXCHANGE_S_ENTERPRISE'), (& $plan '8e0c0a52-6a6c-4d40-8370-dd62790dcd70' 'THREAT_INTELLIGENCE'), (& $plan 'eec0eb4f-6444-4f95-aba0-50c24d67f998' 'AAD_PREMIUM_P2'), (& $plan 'bb73f429-78ef-4ff2-83c8-722b04c3e7d1' 'Intune-EPM'))
# The plans behind the other features E5 brings, by name alone: nothing reads their ids, which are made up. Entra ID
# P1 is not among them: P2 includes it, and the reference fixtures take the demo's P2 away to make a tenant without.
$made = 0
$e5Plans += @(foreach ($n in 'INTUNE_A', 'MDE_LITE', 'WINDEFATP', 'ATP_ENTERPRISE', 'ATA', 'ADALLOM_S_STANDALONE', 'MIP_S_CLP1', 'MIP_S_CLP2', 'MICROSOFTENDPOINTDLP', 'COMMUNICATIONS_DLP', 'M365_ADVANCED_AUDITING', 'INSIDER_RISK', 'EQUIVIO_ANALYTICS', 'MICROSOFT_COMMUNICATION_COMPLIANCE', 'INFORMATION_BARRIERS') { $made++; & $plan (Get-DemoId '7e2f0000' $made) $n })
Write-Demo '01-subscribed-skus' @(
    (& $sku 'SPE_E5' 400 384 1 $e5Plans)
    (& $sku 'Microsoft_365_Copilot' 40 31 2 @((& $plan (Get-DemoId '7e2f0000' 90) 'M365_COPILOT_APPS')))
    (& $sku 'POWER_BI_STANDARD' 1000000 22 3 @((& $plan (Get-DemoId '7e2f0000' 91) 'BI_AZURE_P0')))
)
# What was bought, with its state. The Copilot add-on trial ends in twelve days and is on the expiry calendar; the
# old Visio plan was not renewed and is in its grace period (OP-010).
Write-Demo '01-subscriptions' @(
    @{ SkuPartNumber = 'SPE_E5'; SkuId = (Get-DemoId 'f3000000' 1); Status = 'Enabled'; IsTrial = $false; TotalLicenses = 400; CreatedDateTime = Get-DemoDate 700; NextLifecycleDateTime = Get-DemoDate -160 }
    @{ SkuPartNumber = 'Microsoft_365_Copilot'; SkuId = (Get-DemoId 'f3000000' 2); Status = 'Enabled'; IsTrial = $false; TotalLicenses = 40; CreatedDateTime = Get-DemoDate 240; NextLifecycleDateTime = Get-DemoDate -125 }
    @{ SkuPartNumber = 'Microsoft_Teams_Premium'; SkuId = (Get-DemoId 'f3000000' 4); Status = 'Enabled'; IsTrial = $true; TotalLicenses = 25; CreatedDateTime = Get-DemoDate 18; NextLifecycleDateTime = Get-DemoDate -12 }
    @{ SkuPartNumber = 'VISIOCLIENT'; SkuId = (Get-DemoId 'f3000000' 5); Status = 'Warning'; IsTrial = $false; TotalLicenses = 6; CreatedDateTime = Get-DemoDate 1100; NextLifecycleDateTime = Get-DemoDate -19 }
    @{ SkuPartNumber = 'POWER_BI_STANDARD'; SkuId = (Get-DemoId 'f3000000' 3); Status = 'Enabled'; IsTrial = $false; TotalLicenses = 1000000; CreatedDateTime = Get-DemoDate 900; NextLifecycleDateTime = $null }
)
# No federated domain, so no signing certificate to watch.
Write-Demo '01-federation-settings' @()
# What Microsoft had open on the day, and the Message Center posts with a date to act by (OP-011).
Write-Demo '12-service-health' @(@{ Id = 'EX1180456'; Title = 'Some users may see delays receiving external email'; Service = 'Exchange Online'; Feature = 'E-Mail timely delivery'; Classification = 'advisory'; Status = 'serviceDegradation'; StartDateTime = Get-DemoDate 0.4; LastModifiedDateTime = Get-DemoDate 0.1 })
Write-Demo '12-message-center' @(
    @{ Id = 'MC1198342'; Title = 'Retirement of legacy per-user MFA and self-service password reset policies'; Category = 'planForChange'; Severity = 'high'; IsMajorChange = $true; ActionRequiredByDateTime = Get-DemoDate -20; Services = 'Microsoft Entra'; LastModifiedDateTime = Get-DemoDate 12 }
    @{ Id = 'MC1201877'; Title = 'New default for external meeting chat in Microsoft Teams'; Category = 'planForChange'; Severity = 'normal'; IsMajorChange = $false; ActionRequiredByDateTime = Get-DemoDate -75; Services = 'Microsoft Teams'; LastModifiedDateTime = Get-DemoDate 5 }
)
Write-Demo '12-message-center-summary' @{ Posts = 214; MajorChanges = 9; WithActionDate = 2 }
# The sync features Graph returns for every tenant, synced or not. allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled
# is the temporary bypass that lets a sync change an object's onPremisesObjectIdentifier; off, as Microsoft ships it.
Write-Demo '01-onprem-sync-features' @{ id = $tenantId; configuration = $null; features = @{ passwordSyncEnabled = [bool]$Hybrid; passwordWritebackEnabled = [bool]$Hybrid; blockSoftMatchEnabled = $true; blockCloudObjectTakeoverThroughHardMatchEnabled = $true; allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled = $false } }
Write-Demo '01-company-branding' @{ Present = $true; HasBannerLogo = $true; HasSquareLogo = $true; HasSignInText = $true }

# --- People ------------------------------------------------------------------------------------------------------------
$first = 'Avery', 'Jordan', 'Riley', 'Morgan', 'Casey', 'Quinn', 'Rowan', 'Sasha', 'Emerson', 'Hayden', 'Kendall', 'Marlowe', 'Parker', 'Reese', 'Sawyer', 'Tatum', 'Blake', 'Dakota', 'Ellis', 'Finley', 'Harper', 'Jules', 'Lennox', 'Noel', 'Oakley', 'Peyton', 'Remy', 'Sage', 'Teagan', 'Wren'
$last = 'Abernathy', 'Bellweather', 'Calloway', 'Draycott', 'Ellsworth', 'Fairbanks', 'Greaves', 'Holloway', 'Ingram', 'Jessup', 'Kettering', 'Lindqvist', 'Marchetti', 'Northcott', 'Okonkwo', 'Pembrook', 'Quintero', 'Rasmussen', 'Silvestri', 'Thornbury', 'Underhill', 'Vasquez', 'Whitlock', 'Yarrow', 'Zielinski'
$departments = 'Engineering', 'Engineering', 'Engineering', 'Projects', 'Projects', 'Field Services', 'Finance', 'Operations', 'Sales', 'People', 'IT'
$titles = @{ Engineering = 'Design Engineer'; Projects = 'Project Manager'; 'Field Services' = 'Field Technician'; Finance = 'Accountant'; Operations = 'Operations Coordinator'; Sales = 'Account Executive'; People = 'People Partner'; IT = 'Systems Engineer' }
$users = [System.Collections.Generic.List[object]]::new()
$newUser = {
    param([string] $Id, [string] $Upn, [string] $Name, [string] $Type, [int] $Licenses, [double] $LastDays, [string] $Dept, [bool] $Enabled = $true)
    [ordered]@{
        Id = $Id; UserPrincipalName = $Upn; DisplayName = $Name; AccountEnabled = $Enabled; UserType = $Type; OnPremisesSyncEnabled = $false
        Mail = $(if ($Type -eq 'Member' -and $Licenses -gt 0) { $Upn } else { $null }); GivenName = $(if ($Dept) { $Name.Split(' ')[0] } else { $null }); Surname = $(if ($Dept) { $Name.Split(' ')[-1] } else { $null })
        CreatedDateTime = Get-DemoDate (200 + $rnd.Next(1800)); Department = $(if ($Dept) { $Dept } else { $null }); JobTitle = $(if ($Dept) { $titles[$Dept] } else { $null })
        CompanyName = $(if ($Type -eq 'Member') { 'Fernquill Engineering' } else { $null }); UsageLocation = 'US'; CreationType = $(if ($Type -eq 'Guest') { 'Invitation' } else { $null })
        ExternalUserState = $(if ($Type -eq 'Guest') { 'Accepted' } else { $null }); LicenseCount = $Licenses
        LastInteractiveSignIn = $(if ($LastDays -ge 0) { Get-DemoDate $LastDays } else { $null }); LastNonInteractiveSignIn = $(if ($LastDays -ge 0) { Get-DemoDate ([math]::Max(0, $LastDays - 1)) } else { $null })
        LastSuccessfulSignIn = $(if ($LastDays -ge 0) { Get-DemoDate ([math]::Max(0, $LastDays - 1)) } else { $null })
        OnPremisesSecurityIdentifier = $null
    }
}
$users.Add((& $newUser '11111111-1111-1111-1111-111111111111' "breakglass01@$initial" 'BreakGlass-01' 'Member' 0 41 ''))
$users.Add((& $newUser '11111111-1111-1111-1111-111111111112' "breakglass02@$initial" 'BreakGlass-02' 'Member' 0 41 ''))
$admins = @(
    @{ Id = 'a0000000-0000-4000-8000-000000000001'; Upn = "avery.holloway@$domain"; Name = 'Avery Holloway'; Dept = 'IT' }
    @{ Id = 'a0000000-0000-4000-8000-000000000002'; Upn = "jordan.lindqvist@$domain"; Name = 'Jordan Lindqvist'; Dept = 'IT' }
    @{ Id = 'a0000000-0000-4000-8000-000000000003'; Upn = "riley.okonkwo@$domain"; Name = 'Riley Okonkwo'; Dept = 'IT' }
    @{ Id = 'a0000000-0000-4000-8000-000000000004'; Upn = "morgan.fairbanks@$domain"; Name = 'Morgan Fairbanks'; Dept = 'Finance' }
)
foreach ($a in $admins) { $users.Add((& $newUser $a.Id $a.Upn $a.Name 'Member' 2 0.2 $a.Dept)) }
# The named administrators' sign-in names are taken: a generated person of the same name gets a number.
$seen = @{}; foreach ($a in $admins) { $seen[$a.Upn] = $true }
for ($i = 1; $users.Count -lt 386; $i++) {
    $f = Get-DemoPick $first; $l = Get-DemoPick $last
    $upn = "$($f.ToLower()).$($l.ToLower())@$domain"
    if ($seen.ContainsKey($upn)) { $upn = "$($f.ToLower()).$($l.ToLower())$i@$domain" }
    $seen[$upn] = $true
    $lastDays = $(if (Test-DemoChance 0.04) { 120 + $rnd.Next(200) } elseif (Test-DemoChance 0.02) { -1 } else { $rnd.NextDouble() * 9 })
    $enabled = -not (Test-DemoChance 0.015)
    $users.Add((& $newUser (Get-DemoId 'b1000000' $i) $upn "$f $l" 'Member' $(if ($enabled) { 1 } elseif (Test-DemoChance 0.5) { 1 } else { 0 }) $lastDays (Get-DemoPick $departments) $enabled))
}
$guestDomains = 'brightline-partners.example', 'coldharbor-design.example', 'meridian-survey.example', 'gmail.example'
for ($i = 1; $i -le 26; $i++) {
    $f = Get-DemoPick $first; $l = Get-DemoPick $last; $d = Get-DemoPick $guestDomains
    $users.Add((& $newUser (Get-DemoId 'c2000000' $i) "$($f.ToLower()).$($l.ToLower())_$($d.Replace('.', '_'))#EXT#@$initial" "$f $l" 'Guest' 0 $(if ($i -le 7) { 100 + $rnd.Next(300) } elseif ($i -le 9) { -1 } else { $rnd.NextDouble() * 40 }) ''))
}
# The hybrid half: the workforce is synced from the domain. The break glass accounts, the named administrators and the
# three people who hold a role through a group or PIM stay cloud accounts, as the role files say.
$domainSid = 'S-1-5-21-2416712039-3870117345-1062538114'
if ($Hybrid) {
    $cloudKept = @((Get-DemoId 'b1000000' 1), (Get-DemoId 'b1000000' 2), (Get-DemoId 'b1000000' 4))
    $rid = 1200
    foreach ($u in @($users | Where-Object { $_.UserType -eq 'Member' -and $_.Id -like 'b1000000-*' -and $_.Id -notin $cloudKept })) { $u.OnPremisesSyncEnabled = $true; $u.OnPremisesSecurityIdentifier = "$domainSid-$rid"; $rid++ }
}
$members = @($users | Where-Object { $_.UserType -eq 'Member' })
$synced = @($users | Where-Object { $_.OnPremisesSyncEnabled }).Count
$guests = @($users | Where-Object { $_.UserType -eq 'Guest' })
Write-Demo '06-users' @($users)
Write-Demo '06-users-guests' @($guests)
# Every guest has a sponsor (GV-022).
Write-Demo '06-guest-sponsors' @($guests | ForEach-Object { [ordered]@{ Id = $_.Id; UserPrincipalName = $_.UserPrincipalName; SponsorCount = 1 } })
# Three people outside the named administrators hold a role all the same: one through the admin group, one as
# eligible only, one as someone PIM for Groups lets join the admin group. The collector's admin files include them.
$viaGroup = @($users | Where-Object { $_.Id -eq (Get-DemoId 'b1000000' 1) })[0]
$eligibleOnly = @($users | Where-Object { $_.Id -eq (Get-DemoId 'b1000000' 2) })[0]
$canJoin = @($users | Where-Object { $_.Id -eq (Get-DemoId 'b1000000' 4) })[0]
$alsoHoldRoles = @($viaGroup.Id, $eligibleOnly.Id, $canJoin.Id)
Write-Demo '06-users-admins' @($users | Where-Object { $_.Id -like 'a0000000-*' -or $_.Id -like '11111111-*' -or $_.Id -in $alsoHoldRoles })
Write-Demo '06-users-breakglass-candidates' @($users | Where-Object { $_.Id -like '11111111-*' })
Write-Demo '06-users-summary' @{
    Total = $users.Count; Members = $members.Count; Guests = $guests.Count; Synced = $synced; CloudOnlyMembers = $members.Count - $synced
    Disabled = @($users | Where-Object { -not $_.AccountEnabled }).Count; DisabledWithLicenses = @($users | Where-Object { -not $_.AccountEnabled -and $_.LicenseCount -gt 0 }).Count
    EnabledInactiveMembers = @($members | Where-Object { $_.AccountEnabled -and $_.LastInteractiveSignIn -and [datetime]$_.LastInteractiveSignIn -lt $AsOf.AddDays(-90) }).Count
    EnabledNeverSignedIn = @($users | Where-Object { $_.AccountEnabled -and -not $_.LastInteractiveSignIn }).Count
    EnabledMembers = @($members | Where-Object { $_.AccountEnabled }).Count; EnabledMembersUndated = 0
    EnabledMembersUnused = @($members | Where-Object { $_.AccountEnabled } | Where-Object {
            $seen = @($_.LastInteractiveSignIn, $_.LastNonInteractiveSignIn) | Where-Object { $_ } | ForEach-Object { [datetime]$_ } | Sort-Object -Descending | Select-Object -First 1
            $(if ($seen) { $seen } else { [datetime]$_.CreatedDateTime }) -lt $AsOf.AddDays(-90)
        }).Count
    InactiveGuests = @($guests | Where-Object { -not $_.LastInteractiveSignIn -or [datetime]$_.LastInteractiveSignIn -lt $AsOf.AddDays(-90) }).Count
    PendingGuestInvites = 2; SignInActivityAvailable = $true; StaleDays = 90
}

# Roles: two break glass accounts and one standing Global Administrator, the rest eligible in PIM.
$role = { param([string] $Role, [string] $RoleId, [string] $Type, [hashtable] $Who, [string] $PrincipalType = 'user')
    $r = [ordered]@{ Role = $Role; RoleDefinitionId = $RoleId; AssignmentType = $Type; MemberType = 'Direct'; DirectoryScopeId = '/'; StartDateTime = Get-DemoDate 300; EndDateTime = $null; PrincipalType = $PrincipalType; PrincipalName = $Who.Name; PrincipalUpn = $Who.Upn; PrincipalSynced = $false; PrincipalId = $Who.Id }
    # Graph sends a service principal with no sign-in name and no onPremisesSyncEnabled, so the collector's row has
    # neither (a user's and a group's carry both).
    if ($PrincipalType -eq 'servicePrincipal') { $r.Remove('PrincipalUpn'); $r.Remove('PrincipalSynced') }
    $r
}
$ga = '62e90394-69f5-4237-9190-012177145e10'
$bg1 = @{ Id = '11111111-1111-1111-1111-111111111111'; Name = 'BreakGlass-01'; Upn = "breakglass01@$initial" }
$bg2 = @{ Id = '11111111-1111-1111-1111-111111111112'; Name = 'BreakGlass-02'; Upn = "breakglass02@$initial" }
$active = @(
    (& $role 'Global Administrator' $ga 'Assigned' $bg1)
    (& $role 'Global Administrator' $ga 'Assigned' $bg2)
    (& $role 'Global Administrator' $ga 'Assigned' $admins[0])
    (& $role 'Exchange Administrator' '29232cdf-9323-42fd-ade2-1d097af3e4de' 'Assigned' $admins[1])
    (& $role 'Billing Administrator' 'b0f54661-2d74-4c50-afa3-1ec803f12efe' 'Assigned' $admins[3])
    (& $role 'Intune Administrator' '3a2c62db-5318-420d-8d74-23affee5d9d5' 'Activated' $admins[2])
    # The id is Drawing Vault Sync's service principal below, so the role holder is found in that list (ID-071).
    (& $role 'Application Administrator' '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' 'Assigned' @{ Id = [guid]::new(([System.Security.Cryptography.MD5]::HashData([System.Text.Encoding]::UTF8.GetBytes("sp$(Get-DemoId 'f7000000' 1)")))).ToString(); Name = 'Drawing Vault Sync'; Upn = $null } 'servicePrincipal')
    # A role assigned to a group: whoever is in it holds the role, and the assignment names only the group.
    (& $role 'Helpdesk Administrator' '729827e3-9c14-49f7-bb1b-9608f156bbb8' 'Assigned' @{ Id = '22222222-2222-2222-2222-222222222202'; Name = 'Admins-Privileged'; Upn = $null } 'group')
)
Write-Demo '04-role-assignments-active' $active
$eligibleRoles = @(
    (& $role 'Global Administrator' $ga 'Eligible' $admins[1])
    (& $role 'Security Administrator' '194ae4cb-b126-40b2-bd5b-6091b380977d' 'Eligible' $admins[0])
    (& $role 'Security Administrator' '194ae4cb-b126-40b2-bd5b-6091b380977d' 'Eligible' $admins[2])
    (& $role 'Intune Administrator' '3a2c62db-5318-420d-8d74-23affee5d9d5' 'Eligible' $admins[2])
    (& $role 'Conditional Access Administrator' 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' 'Eligible' $admins[0])
    (& $role 'SharePoint Administrator' 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' 'Eligible' $admins[1])
    # Eligible for a role and nothing else: an administrator all the same.
    (& $role 'User Administrator' 'fe930be7-5e62-47db-91af-98c3a49a38b1' 'Eligible' @{ Id = $eligibleOnly.Id; Name = $eligibleOnly.DisplayName; Upn = $eligibleOnly.UserPrincipalName })
)
Write-Demo '04-role-assignments-pim-eligible' $eligibleRoles
Write-Demo '04-role-assignments-summary' @{ source = 'pim'; active = $active.Count; eligible = $eligibleRoles.Count; permanentGlobalAdmins = 3; roleDefinitions = 112 }
# Everyone who holds a role, one row per person and role, as the collector's role holders step writes it: the
# people the assignments name, the members of the group that holds a role, and the people PIM for Groups lets join it.
$asWho = { param($u) @{ Id = $u.Id; Name = $u.DisplayName; Upn = $u.UserPrincipalName } }
$groupPeople = @(
    @{ Who = $admins[2]; Membership = 'Member' }, @{ Who = (& $asWho $viaGroup); Membership = 'Member' }
    @{ Who = $admins[0]; Membership = 'EligibleMember' }, @{ Who = $admins[1]; Membership = 'EligibleMember' }, @{ Who = (& $asWho $canJoin); Membership = 'EligibleMember' }
)
$holderRow = {
    param($Assignment, [hashtable] $Who, [string] $Held, [string] $Membership = '')
    [ordered]@{
        UserId = $Who.Id; UserPrincipalName = $Who.Upn; DisplayName = $Who.Name; AccountEnabled = $true; Synced = $false
        Role = $Assignment.Role; RoleDefinitionId = $Assignment.RoleDefinitionId; DirectoryScopeId = '/'; AssignmentType = $Assignment.AssignmentType
        Held = $Held; GroupId = $(if ($Membership) { $Assignment.PrincipalId }); GroupName = $(if ($Membership) { $Assignment.PrincipalName }); Membership = $Membership
    }
}
$holders = @(foreach ($a in @($active) + @($eligibleRoles)) {
        if ($a.PrincipalType -eq 'user') { & $holderRow $a @{ Id = $a.PrincipalId; Name = $a.PrincipalName; Upn = $a.PrincipalUpn } $(if ($a.AssignmentType -eq 'Eligible') { 'Eligible' } else { 'Direct' }) }
        elseif ($a.PrincipalType -eq 'group') { foreach ($m in $groupPeople) { & $holderRow $a $m.Who $(if ($m.Membership -eq 'Member' -and $a.AssignmentType -ne 'Eligible') { 'Group' } else { 'EligibleGroup' }) $m.Membership } }
    })
Write-Demo '04-role-holders' $holders
$standing = @($holders | Where-Object { $_.Held -in 'Direct', 'Group' } | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique)
Write-Demo '04-role-holders-summary' @{
    Holders = @($holders | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique).Count
    Direct = @($holders | Where-Object { $_.Held -eq 'Direct' } | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique).Count
    ThroughGroup = @($holders | Where-Object { $_.Held -eq 'Group' } | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique).Count
    EligibleOnly = @($holders | Where-Object { $_.Held -in 'Eligible', 'EligibleGroup' } | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique | Where-Object { $_ -notin $standing }).Count
    GroupsHoldingRoles = 1; GroupsRead = 1; GroupsNotRead = @(); EligibleMembersNotRead = @()
}
# The service principals in the groups that hold a role, as the Role group service principals step writes them: none
# in the demo.
Write-Demo '04-role-holders-service-principals' @()
Write-Demo '04-role-holders-service-principals-summary' @{ GroupsHoldingRoles = 1; GroupsRead = 1; ServicePrincipalGroupsNotRead = @() }
# The role definitions with Entra's privileged flag, as the collector's Role privilege step writes them (beta,
# isPrivileged): the roles the demo's people hold and a few more. Which are marked follows Microsoft's built-in roles
# page (read 2026-11-29); Exchange, SharePoint and Billing Administrator are not.
# Comma-separated: newline-separated arrays inside @( ) are flattened.
$roleDefs = @(
    @('Global Administrator', $ga, $true), @('Privileged Role Administrator', 'e8611ab8-c189-46e8-94e1-60213ab1f814', $true),
    @('Security Administrator', '194ae4cb-b126-40b2-bd5b-6091b380977d', $true), @('Conditional Access Administrator', 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9', $true),
    @('Intune Administrator', '3a2c62db-5318-420d-8d74-23affee5d9d5', $true), @('Application Administrator', '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', $true),
    @('Helpdesk Administrator', '729827e3-9c14-49f7-bb1b-9608f156bbb8', $true), @('User Administrator', 'fe930be7-5e62-47db-91af-98c3a49a38b1', $true),
    @('Global Reader', 'f2ef992c-3afb-46b9-b7cf-a126ee74c451', $true), @('Security Reader', '5d6b6bb7-de71-4623-b4af-96380a352509', $true),
    @('Privileged Authentication Administrator', '7be44c8a-adaf-4e2a-84d6-ab2649e08a13', $true), @('Authentication Administrator', 'c4e39bd9-1100-46d3-8c65-fb160da0071f', $true),
    @('Cloud Application Administrator', '158c047a-c907-4556-b7ef-446551a6b5f7', $true), @('Hybrid Identity Administrator', '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2', $true),
    @('Password Administrator', '966707d0-3269-4727-9be2-8c3a10f19b9d', $true),
    @('Exchange Administrator', '29232cdf-9323-42fd-ade2-1d097af3e4de', $false), @('SharePoint Administrator', 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c', $false),
    @('Billing Administrator', 'b0f54661-2d74-4c50-afa3-1ec803f12efe', $false), @('Teams Administrator', '69091246-20e8-4a56-aa4d-066075b2a7a8', $false),
    @('Reports Reader', '4a5d8f65-41da-4de4-8968-e035b65339cf', $false), @('Directory Synchronization Accounts', 'd29b2b05-8046-44ba-8758-1e26182fcf32', $false)
)
Write-Demo '04-role-privilege' @($roleDefs | ForEach-Object { [ordered]@{ Id = $_[1]; DisplayName = $_[0]; IsBuiltIn = $true; IsPrivileged = $_[2] } })
$pimPolicies = @(
    @{ Role = 'Global Administrator'; RoleDefinitionId = $ga; PolicyId = 'p-ga'; MaxActivationHours = 4; ActivationExpirationRequired = $true; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ActivationAuthContext = ''; ActivationTicketRequired = $false; ApprovalRequired = $true; ApproverCount = 2; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 1; EligibleNoticeToAssignee = $true; EligibleNoticeOtherRecipients = 0; EligibleNoticeToApprovers = $true; EligibleApproverOtherRecipients = 0; ActiveNoticeToAssignee = $true; ActiveNoticeOtherRecipients = 0; ActiveNoticeToApprovers = $true; ActiveApproverOtherRecipients = 0; ActivationNoticeToRequestor = $true; ActivationNoticeOtherRecipients = 0; ActivationNoticeToApprovers = $true; ActivationApproverOtherRecipients = 0 }
    @{ Role = 'Privileged Role Administrator'; RoleDefinitionId = 'e8611ab8-c189-46e8-94e1-60213ab1f814'; PolicyId = 'p-pra'; MaxActivationHours = 4; ActivationExpirationRequired = $true; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ActivationAuthContext = ''; ActivationTicketRequired = $false; ApprovalRequired = $true; ApproverCount = 2; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 1; EligibleNoticeToAssignee = $true; EligibleNoticeOtherRecipients = 0; EligibleNoticeToApprovers = $true; EligibleApproverOtherRecipients = 0; ActiveNoticeToAssignee = $true; ActiveNoticeOtherRecipients = 0; ActiveNoticeToApprovers = $true; ActiveApproverOtherRecipients = 0; ActivationNoticeToRequestor = $true; ActivationNoticeOtherRecipients = 0; ActivationNoticeToApprovers = $true; ActivationApproverOtherRecipients = 0 }
    @{ Role = 'Security Administrator'; RoleDefinitionId = '194ae4cb-b126-40b2-bd5b-6091b380977d'; PolicyId = 'p-sec'; MaxActivationHours = 8; ActivationExpirationRequired = $true; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ActivationAuthContext = ''; ActivationTicketRequired = $false; ApprovalRequired = $false; ApproverCount = 0; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 1; EligibleNoticeToAssignee = $true; EligibleNoticeOtherRecipients = 0; EligibleNoticeToApprovers = $true; EligibleApproverOtherRecipients = 0; ActiveNoticeToAssignee = $true; ActiveNoticeOtherRecipients = 0; ActiveNoticeToApprovers = $true; ActiveApproverOtherRecipients = 0; ActivationNoticeToRequestor = $true; ActivationNoticeOtherRecipients = 0; ActivationNoticeToApprovers = $true; ActivationApproverOtherRecipients = 0 }
    @{ Role = 'Conditional Access Administrator'; RoleDefinitionId = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'; PolicyId = 'p-caa'; MaxActivationHours = 8; ActivationExpirationRequired = $true; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ActivationAuthContext = ''; ActivationTicketRequired = $false; ApprovalRequired = $false; ApproverCount = 0; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 1; EligibleNoticeToAssignee = $true; EligibleNoticeOtherRecipients = 0; EligibleNoticeToApprovers = $true; EligibleApproverOtherRecipients = 0; ActiveNoticeToAssignee = $true; ActiveNoticeOtherRecipients = 0; ActiveNoticeToApprovers = $true; ActiveApproverOtherRecipients = 0; ActivationNoticeToRequestor = $true; ActivationNoticeOtherRecipients = 0; ActivationNoticeToApprovers = $true; ActivationApproverOtherRecipients = 0 }
    @{ Role = 'Intune Administrator'; RoleDefinitionId = '3a2c62db-5318-420d-8d74-23affee5d9d5'; PolicyId = 'p-int'; MaxActivationHours = 10; ActivationExpirationRequired = $true; ActivationMfaRequired = $false; ActivationJustificationRequired = $true; ActivationAuthContext = ''; ActivationTicketRequired = $false; ApprovalRequired = $false; ApproverCount = 0; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 1; EligibleNoticeToAssignee = $true; EligibleNoticeOtherRecipients = 0; EligibleNoticeToApprovers = $true; EligibleApproverOtherRecipients = 0; ActiveNoticeToAssignee = $true; ActiveNoticeOtherRecipients = 0; ActiveNoticeToApprovers = $true; ActiveApproverOtherRecipients = 0; ActivationNoticeToRequestor = $true; ActivationNoticeOtherRecipients = 0; ActivationNoticeToApprovers = $true; ActivationApproverOtherRecipients = 0 }
)
# Every other privileged role has a policy of its own, as PIM keeps one for every role, with the default settings.
$withPolicy = @($pimPolicies | ForEach-Object { $_.Role })
$pimPolicies += @($roleDefs | Where-Object { $_[2] -and $_[0] -notin $withPolicy } | ForEach-Object {
        @{ Role = $_[0]; RoleDefinitionId = $_[1]; PolicyId = "p-$($_[1].Substring(0, 8))"; MaxActivationHours = 8; ActivationExpirationRequired = $true; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ActivationAuthContext = ''; ActivationTicketRequired = $false; ApprovalRequired = $false; ApproverCount = 0; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 1; EligibleNoticeToAssignee = $true; EligibleNoticeOtherRecipients = 0; EligibleNoticeToApprovers = $true; EligibleApproverOtherRecipients = 0; ActiveNoticeToAssignee = $true; ActiveNoticeOtherRecipients = 0; ActiveNoticeToApprovers = $true; ActiveApproverOtherRecipients = 0; ActivationNoticeToRequestor = $true; ActivationNoticeOtherRecipients = 0; ActivationNoticeToApprovers = $true; ActivationApproverOtherRecipients = 0 }
    })
Write-Demo '04-pim-role-policies' $pimPolicies
# PIM's alert for administrators who do not use their privileged roles: on, and it names nobody (ID-081).
Write-Demo '04-pim-alerts' @{ Alert = 'RedundantAssignmentAlert'; IsActive = $false; IsEnabled = $true; LastScannedDateTime = Get-DemoDate 1; Incidents = @() }
# The alerts for stale accounts and for roles assigned outside PIM: on, and they name nobody (ID-084, ID-085).
Write-Demo '04-pim-alert-stale' @{ Alert = 'StaleSignInAlert'; IsActive = $false; IsEnabled = $true; Window = 'P30D'; LastScannedDateTime = Get-DemoDate 1; Incidents = @() }
Write-Demo '04-pim-alert-outside' @{ Alert = 'RolesAssignedOutsidePimAlert'; IsActive = $false; IsEnabled = $true; LastScannedDateTime = Get-DemoDate 1; Incidents = @() }

# --- Tenant-wide policies ------------------------------------------------------------------------------------------------
Write-Demo '02-authorization-policy' @{
    id = 'authorizationPolicy'; displayName = 'Authorization Policy'; allowInvitesFrom = 'adminsAndGuestInviters'; allowedToSignUpEmailBasedSubscriptions = $false; allowEmailVerifiedUsersToJoinOrganization = $false
    blockMsolPowerShell = $true; allowUserConsentForRiskyApps = $false; allowedToUseSSPR = $true; guestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3'
    defaultUserRolePermissions = @{ allowedToCreateApps = $false; allowedToCreateSecurityGroups = $false; allowedToCreateTenants = $false; allowedToReadOtherUsers = $true; allowedToReadBitlockerKeysForOwnedDevice = $true; permissionGrantPoliciesAssigned = @('ManagePermissionGrantsForSelf.microsoft-user-default-low') }
}
Write-Demo '02-security-defaults' @{ id = '00000000-0000-0000-0000-000000000000'; displayName = 'Security Defaults'; isEnabled = $false; controlTypes = @() }
Write-Demo '02-admin-consent-request-policy' @{ isEnabled = $true; notifyReviewers = $true; remindersEnabled = $true; requestDurationInDays = 14; reviewers = @(@{ query = "/users/$($admins[0].Id)"; queryType = 'MicrosoftGraph' }) }
Write-Demo '02-app-management-policy' @{ id = '00000000-0000-0000-0000-000000000000'; displayName = 'Default app management tenant policy'; isEnabled = $false; applicationRestrictions = @{ passwordCredentials = @(); keyCredentials = @() } }
Write-Demo '02-cross-tenant-access-defaults' @{
    id = 'default'; isServiceDefault = $false
    b2bCollaborationInbound = @{ usersAndGroups = @{ accessType = 'allowed'; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = 'allowed'; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } }
    b2bCollaborationOutbound = @{ usersAndGroups = @{ accessType = 'allowed'; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = 'allowed'; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } }
    b2bDirectConnectInbound = @{ usersAndGroups = @{ accessType = 'blocked'; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = 'blocked'; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } }
    inboundTrust = @{ isMfaAccepted = $true; isCompliantDeviceAccepted = $false; isHybridAzureADJoinedDeviceAccepted = $false }
    tenantRestrictions = @{ usersAndGroups = @{ accessType = 'blocked'; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = 'blocked'; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } }
}
# The device settings as Graph sends them (DEV-041 to DEV-045, CA-036): only the IT group may join a device to Entra and
# nobody who joins one becomes its administrator, but Global Administrators are still added as local administrators,
# Microsoft's default; the MFA to register or join is left to Conditional Access.
Write-Demo '02-device-registration-policy' @{
    id = 'deviceRegistrationPolicy'; displayName = 'Device Registration Policy'; userDeviceQuota = 20; multiFactorAuthConfiguration = 'notRequired'
    azureADRegistration = @{ isAdminConfigurable = $false; allowedToRegister = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } }
    azureADJoin = @{
        isAdminConfigurable = $true; allowedToJoin = @{ '@odata.type' = '#microsoft.graph.enumeratedDeviceRegistrationMembership'; users = @(); groups = @(Get-DemoId 'e5000000' 18) }
        localAdmins = @{ enableGlobalAdmins = $true; registeringUsers = @{ '@odata.type' = '#microsoft.graph.noDeviceRegistrationMembership' } }
    }
    localAdminPassword = @{ isEnabled = $true }
}
# Guests cannot sign themselves up (ID-075), and Windows automatic enrolment reaches everyone (DEV-046).
Write-Demo '02-authentication-flows-policy' @{ id = 'authenticationFlowsPolicy'; displayName = 'Authentication flows policy'; selfServiceSignUp = @{ isEnabled = $false } }
Write-Demo '02-mdm-policies' @(
    @{ Id = '0000000a-0000-0000-c000-000000000000'; DisplayName = 'Microsoft Intune'; AppliesTo = 'all' }
    @{ Id = 'd4ebce55-015a-49b5-a083-c84d1797ae8c'; DisplayName = 'Microsoft Intune Enrollment'; AppliesTo = 'none' }
)
Write-Demo '02-cross-tenant-access-partners' @(@{ tenantId = '7e1c0000-0000-4000-8000-00000000b001'; displayName = 'Brightline Partners'; inboundTrust = @{ isMfaAccepted = $true } })
Write-Demo '02-directory-settings' @(@{ DisplayName = 'Password Rule Settings'; TemplateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'; Values = @{ EnableBannedPasswordCheck = 'True'; BannedPasswordCount = 7; EnableBannedPasswordCheckOnPremises = 'False'; BannedPasswordCheckOnPremisesMode = 'Audit'; LockoutThreshold = '10'; LockoutDurationInSeconds = '60' } },
    @{ DisplayName = 'Consent Policy Settings'; TemplateId = 'dffd5d46-495d-40a9-8e21-954ff55e198a'; Values = @{ EnableGroupSpecificConsent = 'false'; BlockUserConsentForRiskyApps = 'True'; EnableAdminConsentRequests = 'true' } })
Write-Demo '02-group-lifecycle-policy' @{ Present = $true; GroupLifetimeInDays = 365; ManagedGroupTypes = 'All'; AlternateNotificationEmails = "it-team@$domain" }
# The beta policy's method targets (AU-017): every method that is on targets all users, as in the v1.0 policy below.
Write-Demo '02-auth-system-preferred' ([ordered]@{ State = 'enabled'; ReportSuspiciousActivityState = 'enabled'; ReportSuspiciousActivityTarget = 'all_users'; MethodTargets = @(foreach ($m in 'Sms', 'MicrosoftAuthenticator', 'Fido2', 'TemporaryAccessPass', 'SoftwareOath') { [ordered]@{ Method = $m; Id = 'all_users'; TargetType = 'group' } }) })
Write-Demo '02-authentication-strengths' @()
Write-Demo '02-authentication-methods-policy' @{
    policyMigrationState = 'migrationComplete'
    registrationEnforcement = @{ authenticationMethodsRegistrationCampaign = @{ state = 'enabled'; snoozeDurationInDays = 1; includeTargets = @(@{ id = 'all_users'; targetType = 'group'; targetedAuthenticationMethod = 'microsoftAuthenticator' }) } }
    authenticationMethodConfigurations = @(
        @{ id = 'Sms'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
        @{ id = 'Voice'; state = 'disabled'; includeTargets = @() }
        @{ id = 'Email'; state = 'disabled'; includeTargets = @() }
        @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; isSoftwareOathEnabled = $false; includeTargets = @(@{ id = 'all_users'; targetType = 'group'; authenticationMode = 'any' }); featureSettings = @{ displayAppInformationRequiredState = @{ state = 'enabled'; includeTarget = @{ targetType = 'group'; id = 'all_users' }; excludeTarget = @{ targetType = 'group'; id = '00000000-0000-0000-0000-000000000000' } }; displayLocationInformationRequiredState = @{ state = 'enabled'; includeTarget = @{ targetType = 'group'; id = 'all_users' }; excludeTarget = @{ targetType = 'group'; id = '00000000-0000-0000-0000-000000000000' } }; numberMatchingRequiredState = @{ state = 'enabled'; includeTarget = @{ targetType = 'group'; id = 'all_users' }; excludeTarget = @{ targetType = 'group'; id = '00000000-0000-0000-0000-000000000000' } } } }
        @{ id = 'Fido2'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }); isAttestationEnforced = $true; isSelfServiceRegistrationAllowed = $true; keyRestrictions = @{ isEnforced = $false; enforcementType = 'block'; aaGuids = @() } }
        @{ id = 'TemporaryAccessPass'; state = 'enabled'; isUsableOnce = $true; defaultLifetimeInMinutes = 60; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
        @{ id = 'X509Certificate'; state = 'disabled'; includeTargets = @() }
        @{ id = 'SoftwareOath'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
    )
}

# --- Authentication ------------------------------------------------------------------------------------------------------
$registration = foreach ($u in $members) {
    $isAdmin = $u.Id -like 'a0000000-*' -or $u.Id -like '11111111-*'
    $methods = $(
        if ($u.Id -like '11111111-*') { 'fido2' }
        elseif ($isAdmin) { $(if ($u.Id -eq $admins[3].Id) { 'microsoftAuthenticatorPush;mobilePhone' } else { 'passKeyDeviceBound;microsoftAuthenticatorPush' }) }
        elseif (Test-DemoChance 0.03) { '' }
        elseif (Test-DemoChance 0.08) { 'mobilePhone' }
        elseif (Test-DemoChance 0.25) { 'microsoftAuthenticatorPasswordless;microsoftAuthenticatorPush;windowsHelloForBusiness' }
        elseif (Test-DemoChance 0.45) { 'microsoftAuthenticatorPush;softwareOneTimePasscode' }
        else { 'microsoftAuthenticatorPush;windowsHelloForBusiness' })
    [ordered]@{
        UserPrincipalName = $u.UserPrincipalName; UserDisplayName = $u.DisplayName; UserType = 'member'; IsAdmin = $isAdmin
        IsMfaRegistered = [bool]$methods; IsMfaCapable = [bool]$methods; IsPasswordlessCapable = $methods -match 'passKey|fido2|Passwordless|windowsHello'
        IsSsprRegistered = [bool]$methods; IsSsprEnabled = $true; IsSsprCapable = [bool]$methods
        IsSystemPreferredAuthenticationMethodEnabled = $true; SystemPreferredAuthenticationMethods = $(if ($methods -match 'passKey|fido2') { 'Fido2' } elseif ($methods) { 'PushNotification' } else { '' })
        UserPreferredMethodForSecondaryAuthentication = $(if ($methods -match 'microsoftAuthenticator') { 'push' } elseif ($methods) { 'sms' } else { 'none' })
        LastUpdatedDateTime = Get-DemoDate 1; MethodsRegistered = $methods
    }
}
$registration = @($registration)
Write-Demo '05-auth-registration' $registration
$holderUpns = @($holders | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique)
# The role holders' rows, as the collector writes them.
Write-Demo '05-auth-registration-admins' @($registration | Where-Object { $_.UserPrincipalName -in $holderUpns })
$pct = { param($Rows, [scriptblock] $Test) [math]::Floor(1000 * @($Rows | Where-Object $Test).Count / [math]::Max(1, @($Rows).Count)) / 10 }
# What the report reads from the registration list, counted as the collector counts it: no device-bound method is phishable.
$deviceBound = 'fido2', 'passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator', 'passKeyDeviceBoundWindowsHello', 'windowsHelloForBusiness', 'x509Certificate', 'x509CertificateMultiFactor'
$phishableRows = @($registration | Where-Object { @(([string]$_.MethodsRegistered).Split(';') | Where-Object { $_ -in $deviceBound }).Count -eq 0 })
Write-Demo '05-auth-registration-summary' @{
    Tally = [ordered]@{ Users = $registration.Count; SsprEnabled = @($registration | Where-Object IsSsprEnabled).Count; Phishable = $phishableRows.Count; PhishableAdmins = @($phishableRows | Where-Object { $_.IsAdmin -or $_.UserPrincipalName -in $holderUpns }).Count }
    TotalMembers = $registration.Count; Admins = @($registration | Where-Object IsAdmin).Count
    MfaRegistered = @($registration | Where-Object { $_.IsMfaRegistered }).Count; MfaRegisteredPct = & $pct $registration { $_.IsMfaRegistered }; PasswordlessCapablePct = & $pct $registration { $_.IsPasswordlessCapable }; SsprRegisteredPct = & $pct $registration { $_.IsSsprRegistered }
    AdminsNotPasswordless = @($registration | Where-Object { $_.IsAdmin -and -not $_.IsPasswordlessCapable }).Count; AdminsNoMfa = 0
    UsersWithSms = @($registration | Where-Object { $_.MethodsRegistered -match 'mobilePhone' }).Count
    UsersWithPasskeyOrFido = @($registration | Where-Object { $_.MethodsRegistered -match 'passKey|fido2' }).Count
    UsersWithWhfb = @($registration | Where-Object { $_.MethodsRegistered -match 'windowsHello' }).Count
    StrongestMethod = @{
        PhishingResistant = @($registration | Where-Object { $_.MethodsRegistered -match 'passKey|fido2|windowsHello' }).Count
        Passwordless = @($registration | Where-Object { $_.MethodsRegistered -match 'Passwordless' -and $_.MethodsRegistered -notmatch 'passKey|fido2|windowsHello' }).Count
        Authenticator = @($registration | Where-Object { $_.MethodsRegistered -match 'microsoftAuthenticatorPush' -and $_.MethodsRegistered -notmatch 'passKey|fido2|windowsHello|Passwordless' }).Count
        PhoneOnly = @($registration | Where-Object { $_.MethodsRegistered -eq 'mobilePhone' }).Count
        None = @($registration | Where-Object { -not $_.MethodsRegistered }).Count
    }
}
Write-Demo '05-per-user-mfa-summary' @{ Users = $members.Count; Members = $members.Count; Mode = 'all'; SampleSize = $members.Count; Enforced = 0; Enabled = 0; Disabled = $members.Count; Errors = 0; FirstError = $null }
Write-Demo '05-per-user-mfa' @($members | Select-Object -First 25 | ForEach-Object { @{ UserPrincipalName = $_.UserPrincipalName; Status = 200; PerUserMfaState = 'disabled' } })

# Sign-ins, last 7 days.
$byDay = [ordered]@{}; for ($d = 6; $d -ge 0; $d--) { $day = $AsOf.AddDays(-$d); $byDay[$day.ToString('MM/dd/yyyy')] = $(if ($day.DayOfWeek -in 'Saturday', 'Sunday') { 1400 + $rnd.Next(500) } else { 9800 + $rnd.Next(2200) }) }
$total = ($byDay.Values | Measure-Object -Sum).Sum
Write-Demo '06-signins-summary' @{
    WindowStartUtc = Get-DemoDate 7; WindowEndUtc = Get-DemoDate 0; Days = 7; SignIns = $total; Interactive = [int]($total * 0.18); Failures = [int]($total * 0.021); MfaRequired = [int]($total * 0.09); Risky = 6
    LegacySignIns = 0; LegacyUsers = 0; LegacyUsersCapped = $false; Pages = 12
    ByClientApp = [ordered]@{ Browser = [int]($total * 0.41); 'Mobile Apps and Desktop clients' = [int]($total * 0.59) }
    ByConditionalAccessStatus = [ordered]@{ success = [int]($total * 0.93); notApplied = [int]($total * 0.05); failure = [int]($total * 0.02) }
    ByDay = $byDay; ByCountry = [ordered]@{ US = [int]($total * 0.96); CA = [int]($total * 0.025); GB = [int]($total * 0.01); NG = 31; RU = 12 }
    FailuresByErrorCode = [ordered]@{ '50126' = 188; '50074' = 140; '53003' = 37; '50140' = 92; '50053' = 9 }
    Scope = 'Interactive user sign-ins, as auditLogs/signIns returns them by default. Non-interactive and service principal sign-ins are not counted.'
    ReportOnlyPolicies = @(
        [ordered]@{ Id = 'p-004'; Name = 'CA-004-Guests-Require MFA and limit apps'; WouldBlock = 12; WouldInterrupt = 340; WouldPass = 1180; UsersAffected = 46; UsersAffectedOrMore = $false }
        [ordered]@{ Id = 'p-008'; Name = 'Sign-in risk: require MFA (report-only pilot)'; WouldBlock = 0; WouldInterrupt = 6; WouldPass = 2210; UsersAffected = 5; UsersAffectedOrMore = $false }
    )
    AdminSignIns = @($admins | ForEach-Object { @{ UserPrincipalName = $_.Upn; SignIns = 40 + $rnd.Next(60); SingleFactor = 0; Failures = $rnd.Next(3); LastSignIn = Get-DemoDate 0.3 } })
    SprayAddresses = @(); SprayTrackingCapped = $false
}
Write-Demo '06-signins-legacy-users' @()
# One user at high risk, flagged yesterday and still inside ID-015's week, so ID-015 passes on that row's date. ID-015
# judges only high-risk rows, and the demo is dated from the day it is built, so without this row no date in the file
# decides it (tests/PropertyContract.Tests.ps1, 'A risky user whose date decides ID-015'). Every row is atRisk or
# confirmedCompromised, the only states the collector asks Graph for.
Write-Demo '11-risky-users' @(
    @{ UserPrincipalName = $members[40].UserPrincipalName; RiskLevel = 'medium'; RiskState = 'atRisk'; RiskLastUpdatedDateTime = Get-DemoDate 3 }
    @{ UserPrincipalName = $members[95].UserPrincipalName; RiskLevel = 'low'; RiskState = 'atRisk'; RiskLastUpdatedDateTime = Get-DemoDate 30 }
    @{ UserPrincipalName = $members[71].UserPrincipalName; RiskLevel = 'high'; RiskState = 'atRisk'; RiskLastUpdatedDateTime = Get-DemoDate 1 }
)
# No application is flagged (ID-087).
Write-Demo '11-risky-workload-identities' @()
Write-Demo '11-risk-detections-30d' @(
    @{ RiskEventType = 'unfamiliarFeatures'; RiskLevel = 'medium'; DetectedDateTime = Get-DemoDate 3; UserPrincipalName = $members[40].UserPrincipalName }
    @{ RiskEventType = 'leakedCredentials'; RiskLevel = 'high'; DetectedDateTime = Get-DemoDate 1; UserPrincipalName = $members[71].UserPrincipalName }
)

# --- Groups and apps ---------------------------------------------------------------------------------------------------------
$groups = [System.Collections.Generic.List[object]]::new()
$group = { param([string] $Id, [string] $Name, [string] $Kind, [bool] $Dynamic = $false, [bool] $RoleAssignable = $false, [string] $Visibility = $null, [int] $Licensed = 0) [ordered]@{ Id = $Id; DisplayName = $Name; OnPremisesSyncEnabled = $false; CreatedDateTime = Get-DemoDate (100 + $rnd.Next(1200)); Visibility = $Visibility; IsAssignableToRole = $RoleAssignable; ExpirationDateTime = $null; MembershipRule = $(if ($Dynamic) { '(user.department -ne null)' } else { $null }); Kind = $Kind; Dynamic = $Dynamic; Licensed = $Licensed } }
$groups.Add((& $group '22222222-2222-2222-2222-222222222201' 'CA-Exclude-BreakGlass' 'Security' $false $true))
$groups.Add((& $group '22222222-2222-2222-2222-222222222202' 'Admins-Privileged' 'Security' $false $true))
$groups.Add((& $group '22222222-2222-2222-2222-222222222203' 'All Staff' 'Security' $true $false $null 1))
$groups.Add((& $group '22222222-2222-2222-2222-222222222299' 'Copilot Pilot' 'Security' $false $false $null 1))
$projects = 'Riverside Bridge', 'Harbor Terminal', 'North Campus', 'Water Treatment Upgrade', 'Transit Depot', 'Library Retrofit', 'Solar Field', 'Hospital Wing', 'Rail Crossing', 'Data Center'
$n = 0
foreach ($p in $projects) { $n++; $groups.Add((& $group (Get-DemoId 'e5000000' $n) "Project - $p" 'Microsoft 365' $false $false $(if ($n -le 8) { 'Private' } else { 'Public' }))) }
foreach ($d in 'Engineering', 'Projects', 'Field Services', 'Finance', 'Operations', 'Sales', 'People', 'IT') { $n++; $groups.Add((& $group (Get-DemoId 'e5000000' $n) $d 'Microsoft 365' $true $false 'Private')) }
foreach ($d in 'Intune - Windows', 'Intune - macOS', 'Intune - Phones', 'Printers', 'VPN Users') { $n++; $groups.Add((& $group (Get-DemoId 'e5000000' $n) $d 'Security' ($d -like 'Intune*'))) }
# One device group takes its members from two others by a memberOf rule, moved to MemberOf Next (GV-014).
$memberOfGroup = @($groups | Where-Object { $_.DisplayName -eq 'Intune - Phones' })[0]
$memberOfGroup.MembershipRule = "user.memberOf -any (group.objectId -in ['$(Get-DemoId 'e5000000' 13)', '$(Get-DemoId 'e5000000' 15)'])"
Write-Demo '07-groups' @($groups)
Write-Demo '07-groups-memberof' @(@{ Id = $memberOfGroup.Id; DisplayName = $memberOfGroup.DisplayName; DynamicMembershipPriority = 'Standard' })
# Every dynamic group's rule processing has succeeded (GV-023).
Write-Demo '07-groups-dynamic-status' @($groups | Where-Object { $_.Dynamic } | ForEach-Object { [ordered]@{ Id = $_.Id; DisplayName = $_.DisplayName; ProcessingState = 'On'; Status = 'Succeeded' } })
# Whether each group a Conditional Access policy names is protected (CA-039): two role-assignable ones, one that anyone who
# manages groups can change, and one that is gone.
Write-Demo '07-ca-groups' @(
    @{ Id = '22222222-2222-2222-2222-222222222201'; Exists = $true; DisplayName = 'CA-Exclude-ServiceAccounts'; IsAssignableToRole = $true; IsManagementRestricted = $null }
    @{ Id = '22222222-2222-2222-2222-222222222202'; Exists = $true; DisplayName = 'CA-Exclude-MFA-Legacy'; IsAssignableToRole = $true; IsManagementRestricted = $null }
    @{ Id = '22222222-2222-2222-2222-222222222203'; Exists = $true; DisplayName = 'CA-Exclude-LegacyAuth-Printers'; IsAssignableToRole = $null; IsManagementRestricted = $null }
    @{ Id = '22222222-2222-2222-2222-222222222299'; Exists = $false }
)
$byKind = [ordered]@{}; foreach ($x in $groups) { $byKind[[string]$x.Kind] = 1 + $(if ($byKind.Contains([string]$x.Kind)) { $byKind[[string]$x.Kind] } else { 0 }) }
Write-Demo '07-groups-summary' @{ Groups = $groups.Count; ByKind = $byKind; RoleAssignable = @($groups | Where-Object { $_.IsAssignableToRole }).Count; Synced = @($groups | Where-Object { $_.OnPremisesSyncEnabled }).Count; Licensed = @($groups | Where-Object { $_.Licensed }).Count; Dynamic = @($groups | Where-Object { $_.Dynamic }).Count }
Write-Demo '07-groups-ownerless' @(@{ Id = (Get-DemoId 'e5000000' 9); DisplayName = 'Project - Rail Crossing'; Kind = 'Microsoft 365'; CreatedDateTime = Get-DemoDate 640 }, @{ Id = (Get-DemoId 'e5000000' 10); DisplayName = 'Project - Data Center'; Kind = 'Microsoft 365'; CreatedDateTime = Get-DemoDate 410 })
Write-Demo '07-groups-ownerless-summary' @{ UnifiedGroups = 18; Ownerless = 2 }

Write-Demo '10-app-registrations' @(
    @{ Id = (Get-DemoId 'f6000000' 1); AppId = (Get-DemoId 'f7000000' 1); DisplayName = 'Drawing Vault Sync'; SignInAudience = 'AzureADMyOrg'; PublisherDomain = $domain; CreatedDateTime = Get-DemoDate 900; Secrets = 1; Certs = 0; EarliestExpiry = Get-DemoDate -19; NextExpiry = Get-DemoDate -19; LatestExpiry = Get-DemoDate -19; ExpiredCredentials = 0; PropertyLockEnabled = $false; LongestCertDays = 0; WildcardRedirects = 0; HttpRedirects = 0; ShortenerRedirects = 0 }
    @{ Id = (Get-DemoId 'f6000000' 2); AppId = (Get-DemoId 'f7000000' 2); DisplayName = 'Timesheet Export'; SignInAudience = 'AzureADMyOrg'; PublisherDomain = $domain; CreatedDateTime = Get-DemoDate 1200; Secrets = 2; Certs = 0; EarliestExpiry = Get-DemoDate 60; NextExpiry = Get-DemoDate -200; LatestExpiry = Get-DemoDate -200; ExpiredCredentials = 1; PropertyLockEnabled = $false; LongestCertDays = 0; WildcardRedirects = 0; HttpRedirects = 0; ShortenerRedirects = 0 }
    @{ Id = (Get-DemoId 'f6000000' 3); AppId = (Get-DemoId 'f7000000' 3); DisplayName = 'Intranet Search'; SignInAudience = 'AzureADMyOrg'; PublisherDomain = $domain; CreatedDateTime = Get-DemoDate 400; Secrets = 0; Certs = 1; EarliestExpiry = Get-DemoDate -280; NextExpiry = Get-DemoDate -280; LatestExpiry = Get-DemoDate -280; ExpiredCredentials = 0; PropertyLockEnabled = $false; LongestCertDays = 730; WildcardRedirects = 0; HttpRedirects = 0; ShortenerRedirects = 0 }
    @{ Id = (Get-DemoId 'f6000000' 4); AppId = (Get-DemoId 'f7000000' 4); DisplayName = 'Plotter Gateway'; SignInAudience = 'AzureADMyOrg'; PublisherDomain = $domain; CreatedDateTime = Get-DemoDate 600; Secrets = 0; Certs = 1; EarliestExpiry = Get-DemoDate -500; NextExpiry = Get-DemoDate -500; LatestExpiry = Get-DemoDate -500; ExpiredCredentials = 0; PropertyLockEnabled = $false; LongestCertDays = 180; WildcardRedirects = 0; HttpRedirects = 0; ShortenerRedirects = 0 }
)
# The credentials above by the day they end, as the collector counts them: one lapsed, two within 200 days, two later.
$endsOn = [ordered]@{}; foreach ($d in 19, 200) { $endsOn[$AsOf.AddDays($d).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)] = 1 }
Write-Demo '10-app-registrations-summary' ([ordered]@{ Applications = 4; CredentialsNotRead = 0; Credentials = 5; Expired = 1; Undated = 0; Later = 2; DueByDay = $endsOn })
# The owners of each registration, as the owners step writes them: OwnerCount counts every owner, UserOwnerCount the
# users, OwnerUpns names them and OwnerIds holds every owner's id. Plotter Gateway's second owner is a service
# principal. Drawing Vault Sync holds a directory role, and its owner is only eligible for one that covers it (ID-071).
$owners = { param([int] $N, [string] $Name, [int] $Count, [string[]] $Users, [string[]] $Ids) [ordered]@{ Id = (Get-DemoId 'f6000000' $N); AppId = (Get-DemoId 'f7000000' $N); DisplayName = $Name; OwnerCount = $Count; UserOwnerCount = @($Users).Count; OwnerUpns = (@($Users) -join ';'); OwnersCapped = $false; OwnerIds = (@($Ids) -join ';'); OwnerIdsComplete = $true } }
Write-Demo '10-app-registration-owners' @(
    (& $owners 1 'Drawing Vault Sync' 1 @($admins[1].Upn) @($admins[1].Id))
    (& $owners 2 'Timesheet Export' 1 @($admins[3].Upn) @($admins[3].Id))
    (& $owners 3 'Intranet Search' 0 @() @())
    (& $owners 4 'Plotter Gateway' 2 @($admins[0].Upn) @($admins[0].Id, (Get-DemoId 'd4000000' 7)))
)
# The deployment pipeline signs in as Drawing Vault Sync from GitHub Actions, trusting the repository by its numeric ids,
# and a cluster's workload from another issuer (ID-088).
Write-Demo '10-app-federated-credentials' @(
    [ordered]@{ Id = (Get-DemoId 'f6000000' 1); AppId = (Get-DemoId 'f7000000' 1); DisplayName = 'Drawing Vault Sync'; CredentialId = (Get-DemoId 'f8000000' 1); CredentialName = 'github-deploy'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:fernquill@40112233/drawing-vault@771100221:environment:production' }
    [ordered]@{ Id = (Get-DemoId 'f6000000' 1); AppId = (Get-DemoId 'f7000000' 1); DisplayName = 'Drawing Vault Sync'; CredentialId = (Get-DemoId 'f8000000' 2); CredentialName = 'aks-sync-worker'; Issuer = 'https://eastus.oic.prod-aks.azure.com/00000000-0000-0000-0000-000000000000/11111111-1111-1111-1111-111111111111/'; Subject = 'system:serviceaccount:vault:sync-worker' }
)
Write-Demo '10-app-federated-credentials-summary' ([ordered]@{ Applications = 4; ApplicationsWithCredentials = 1; Credentials = 2; CredentialsNotRead = 0 })
# The id of a demo service principal, from its application id: the grants below and the service principal list agree on it.
$spId = { param([string] $AppId) [guid]::new(([System.Security.Cryptography.MD5]::HashData([System.Text.Encoding]::UTF8.GetBytes("sp$AppId")))).ToString() }
Write-Demo '10-graph-app-permissions' @(
    @{ PrincipalDisplayName = 'Drawing Vault Sync'; PrincipalId = (& $spId (Get-DemoId 'f7000000' 1)); PrincipalType = 'ServicePrincipal'; Permission = 'Sites.ReadWrite.All'; CreatedDateTime = Get-DemoDate 900 }
    @{ PrincipalDisplayName = 'Timesheet Export'; PrincipalId = (& $spId (Get-DemoId 'f7000000' 2)); PrincipalType = 'ServicePrincipal'; Permission = 'User.Read.All'; CreatedDateTime = Get-DemoDate 1200 }
    @{ PrincipalDisplayName = 'Mailbox Archiver'; PrincipalId = (& $spId (Get-DemoId 'f7000000' 5)); PrincipalType = 'ServicePrincipal'; Permission = 'Mail.ReadWrite'; CreatedDateTime = Get-DemoDate 700 }
)
# The application permissions on Exchange Online and SharePoint Online, which are APIs of their own.
Write-Demo '10-exchange-sharepoint-app-permissions' @(
    @{ Resource = 'Office 365 Exchange Online'; PrincipalDisplayName = 'Mailbox Archiver'; PrincipalId = (& $spId (Get-DemoId 'f7000000' 5)); PrincipalType = 'ServicePrincipal'; Permission = 'IMAP.AccessAsApp'; CreatedDateTime = Get-DemoDate 700 }
)
# When each application last signed in. Timesheet Export stopped in the spring, and Mailbox Archiver has no sign-in
# on record at all: both still hold their Graph permissions (ID-024).
Write-Demo '10-app-signin-activity' @(
    @{ AppId = (Get-DemoId 'f7000000' 1); LastSignIn = Get-DemoDate 0.3 }
    @{ AppId = (Get-DemoId 'f7000000' 2); LastSignIn = Get-DemoDate 212 }
    @{ AppId = (Get-DemoId 'f7000000' 3); LastSignIn = Get-DemoDate 2 }
    @{ AppId = (Get-DemoId 'f7000000' 4); LastSignIn = Get-DemoDate 1 }
)
$sp = { param([string] $AppId, [string] $Name, [bool] $HomeApp = $false, [bool] $Assignment = $false, [bool] $Enabled = $true) [ordered]@{ Id = [guid]::new(([System.Security.Cryptography.MD5]::HashData([System.Text.Encoding]::UTF8.GetBytes("sp$AppId")))).ToString(); AppId = $AppId; DisplayName = $Name; AccountEnabled = $Enabled; ServicePrincipalType = 'Application'; AppOwnerOrganizationId = $(if ($HomeApp) { $tenantId } else { 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' }); PreferredSingleSignOnMode = $null; SignInAudience = $(if ($HomeApp) { 'AzureADMyOrg' } else { 'AzureADMultipleOrgs' }); AppRoleAssignmentRequired = $Assignment; CreatedDateTime = Get-DemoDate 800; HomeTenantApp = $HomeApp; IsEnterpriseAppListed = $true; SamlCertExpiry = $null; HasExpiredCreds = $false; Secrets = 0; Certs = 0; SigningCredentials = 0; OwnerCount = $(if ($HomeApp) { 1 } else { 0 }); OwnerIds = $(if ($HomeApp) { $admins[0].Id } else { '' }); OwnerIdsComplete = $true } }
Write-Demo '10-service-principals' @(
    (& $sp '14d82eec-204b-4c2f-b7e8-296a70dab67e' 'Microsoft Graph Command Line Tools' $false $true)
    (& $sp 'de8bc8b5-d9f9-48b1-a8ad-b748da725064' 'Graph Explorer' $false $true)
    (& $sp '04b07795-8ddb-461a-bbee-02f9e1bf7b46' 'Microsoft Azure CLI' $false $false)
    (& $sp '1950a258-227b-4e31-a9cf-717495945fc2' 'Microsoft Azure PowerShell' $false $false)
    (& $sp 'fb78d390-0c51-40cd-8e17-fdbfab77341b' 'Microsoft Exchange REST API Based Powershell' $false $true)
    (& $sp '9bc3ab49-b65d-410a-85ad-de819febfddc' 'Microsoft SharePoint Online Management Shell' $false $true)
    (& $sp '12128f48-ec9e-42f0-b203-ea49fb6af367' 'MS Teams Powershell Cmdlets' $false $true)
    (& $sp (Get-DemoId 'f7000000' 1) 'Drawing Vault Sync' $true $false)
    (& $sp (Get-DemoId 'f7000000' 2) 'Timesheet Export' $true $false)
    (& $sp (Get-DemoId 'f7000000' 3) 'Intranet Search' $true $true)
    (& $sp (Get-DemoId 'f7000000' 4) 'Plotter Gateway' $true $true)
    (& $sp (Get-DemoId 'f7000000' 5) 'Mailbox Archiver' $true $false)
)
Write-Demo '10-service-principals-summary' ([ordered]@{ ServicePrincipals = 12; CredentialsNotRead = 0; SamlCertificates = 0; SamlExpired = 0; SamlUndated = 0; SamlLater = 0; SamlDueByDay = [ordered]@{} })
# No application with single sign-on is open to every account, so there is no provisioning to read (GV-018).
Write-Demo '10-app-provisioning' @()
# One application is published through Application Proxy, behind an Entra sign-in (ID-077).
Write-Demo '10-app-proxy' @(@{ Id = (Get-DemoId 'f6000000' 4); AppId = (Get-DemoId 'f7000000' 4); DisplayName = 'Plotter Gateway'; ExternalAuthenticationType = 'aadPreAuthentication' })
# Two administrators each granted an application more than it needs, on their own behalf, years ago (ID-078, ID-079).
Write-Demo '10-oauth2-delegated-grants' @(
    @{ ClientId = 'd4000000-0000-4000-8000-000000000020'; ConsentType = 'AllPrincipals'; PrincipalId = $null; ResourceId = 'd4000000-0000-4000-8000-000000000030'; Scope = 'User.Read offline_access openid profile' }
    @{ ClientId = (& $spId (Get-DemoId 'f7000000' 2)); ConsentType = 'Principal'; PrincipalId = $admins[0].Id; ResourceId = 'd4000000-0000-4000-8000-000000000030'; Scope = 'User.Read UserAuthenticationMethod.ReadWrite.All' }
    @{ ClientId = (& $spId (Get-DemoId 'f7000000' 1)); ConsentType = 'Principal'; PrincipalId = $admins[1].Id; ResourceId = 'd4000000-0000-4000-8000-000000000030'; Scope = 'User.Read Group.ReadWrite.All' }
)

# --- AI agents ------------------------------------------------------------------------------------------------------------------
# Three agents made from two blueprints. Site Diary Assistant is looked after: an owner, a sponsor, a user account of
# its own. RFI Triage Agent has neither, and its blueprint holds a secret valid for three years and passes on every
# permission it has. Tender Research Pilot was switched off after a trial and left where it was. No Conditional
# Access policy names agents (ID-047 to ID-056, CA-030, CA-031).
$agentId = { param([int] $N) Get-DemoId 'a9000000' $N }
Write-Demo '10-agent-identities' @(
    [ordered]@{ Id = (& $agentId 1); AppId = (& $agentId 11); DisplayName = 'Site Diary Assistant'; AccountEnabled = $true; CreatedDateTime = (Get-DemoDate 140); BlueprintAppId = (& $agentId 21); CreatedByAppId = (& $agentId 21); DisabledByMicrosoft = $null; Owners = 1; Sponsors = 1 }
    [ordered]@{ Id = (& $agentId 2); AppId = (& $agentId 12); DisplayName = 'RFI Triage Agent'; AccountEnabled = $true; CreatedDateTime = (Get-DemoDate 95); BlueprintAppId = (& $agentId 22); CreatedByAppId = (& $agentId 22); DisabledByMicrosoft = $null; Owners = 0; Sponsors = 0 }
    [ordered]@{ Id = (& $agentId 3); AppId = (& $agentId 13); DisplayName = 'Tender Research Pilot'; AccountEnabled = $false; CreatedDateTime = (Get-DemoDate 260); BlueprintAppId = (& $agentId 22); CreatedByAppId = (& $agentId 22); DisabledByMicrosoft = $null; Owners = 1; Sponsors = 0 }
)
Write-Demo '10-agent-blueprint-principals' @(
    [ordered]@{ Id = (& $agentId 31); AppId = (& $agentId 21); DisplayName = 'Site Diary Assistant'; AccountEnabled = $true; AppOwnerOrganizationId = $tenantId; HomeTenant = $true; AppRoleAssignmentRequired = $true; EnabledAppRoles = 1; Owners = 1; Sponsors = 1 }
    [ordered]@{ Id = (& $agentId 32); AppId = (& $agentId 22); DisplayName = 'RFI Triage'; AccountEnabled = $true; AppOwnerOrganizationId = $tenantId; HomeTenant = $true; AppRoleAssignmentRequired = $false; EnabledAppRoles = 0; Owners = 1; Sponsors = 1 }
)
Write-Demo '10-agent-blueprints' @(
    [ordered]@{ Id = (& $agentId 41); AppId = (& $agentId 21); DisplayName = 'Site Diary Assistant'; CreatedDateTime = (Get-DemoDate 150); SignInAudience = 'AzureADMyOrg'; ActiveSecrets = 0; Certs = 0; ExpiredCredentials = 0; LongestCredentialDays = 0; FederatedCredentials = $null; WildcardRedirects = 0; HttpRedirects = 0; InheritAllScopes = 0; InheritAllRoles = 0; Owners = 1; Sponsors = 1 }
    [ordered]@{ Id = (& $agentId 42); AppId = (& $agentId 22); DisplayName = 'RFI Triage'; CreatedDateTime = (Get-DemoDate 270); SignInAudience = 'AzureADMyOrg'; ActiveSecrets = 1; Certs = 0; ExpiredCredentials = 0; LongestCredentialDays = 1095; FederatedCredentials = 0; WildcardRedirects = 0; HttpRedirects = 0; InheritAllScopes = 1; InheritAllRoles = 0; Owners = 1; Sponsors = 1 }
)
Write-Demo '10-agent-users' @(
    [ordered]@{ Id = (& $agentId 51); DisplayName = 'Site Diary Assistant'; UserPrincipalName = "site.diary.assistant@$domain"; AccountEnabled = $true; ParentId = (& $agentId 1) }
)
Write-Demo '10-agent-ca-policies' @()
Write-Demo '10-agent-summary' ([ordered]@{ AgentIdentities = 3; Blueprints = 2; BlueprintPrincipals = 2; AgentUsers = 1; PoliciesForAgents = 0; NotRead = @() })

# --- Conditional Access: the anonymized sample, renamed to this tenant ------------------------------------------------------
$ca = Join-Path $PSScriptRoot '..' 'ca-snapshot'
foreach ($f in 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'group-scope', 'resolved-names') {
    $text = (Get-Content -Raw -LiteralPath (Join-Path $ca "$f.json")).Replace('breakglass01@contoso.example', "breakglass01@$initial").Replace('breakglass02@contoso.example', "breakglass02@$initial").Replace('contoso.example', $domain)
    [System.IO.File]::WriteAllText((Join-Path $ev "$f.json"), $text, $utf8); $written.Add("$f.json")
}
$meta = Get-Content -Raw -LiteralPath (Join-Path $ca 'metadata.json') | ConvertFrom-Json -AsHashtable
$meta['tenantId'] = $tenantId; $meta['account'] = "posture-run@$domain"; $meta['timestampUtc'] = $AsOf.ToString('o')
Write-Demo 'metadata' $meta

# --- Devices -------------------------------------------------------------------------------------------------------------------
$fleet = [System.Collections.Generic.List[object]]::new()
$people = @($members | Where-Object { $_.AccountEnabled -and $_.Id -notlike '11111111-*' })
$build = @('10.0.26100.6899', '10.0.26100.6899', '10.0.26100.6899', '10.0.26100.6584', '10.0.22631.6060')
for ($i = 1; $i -le 296; $i++) {
    $os = $(if ($i -le 228) { 'Windows' } elseif ($i -le 252) { 'macOS' } elseif ($i -le 290) { 'iOS' } else { 'Android' })
    $owner = $people[$i % $people.Count]
    $compliant = $(if ($os -eq 'Windows') { -not (Test-DemoChance 0.06) } elseif ($os -eq 'macOS') { -not (Test-DemoChance 0.12) } else { -not (Test-DemoChance 0.04) })
    $name = $(switch ($os) { 'Windows' { 'FQ-{0}' -f ('{0:X6}' -f (1048576 + $i * 7919)) } 'macOS' { "FQ-MAC-$('{0:D3}' -f $i)" } 'iOS' { "iPhone-$('{0:D3}' -f $i)" } default { "Android-$('{0:D3}' -f $i)" } })
    $fleet.Add([ordered]@{
            Id = Get-DemoId '9a000000' $i; DeviceName = $name; UserPrincipalName = $owner.UserPrincipalName; OperatingSystem = $os
            OSVersion = $(switch ($os) { 'Windows' { Get-DemoPick $build } 'macOS' { Get-DemoPick @('26.1', '26.1', '15.7.2') } 'iOS' { Get-DemoPick @('26.1', '26.0.1', '18.7.2') } default { '16' } })
            SkuFamily = $(if ($os -eq 'Windows') { 'Enterprise' } else { '' }); ComplianceState = $(if ($compliant) { 'compliant' } elseif (Test-DemoChance 0.3) { 'inGracePeriod' } else { 'noncompliant' })
            ManagementAgent = 'mdm'; JoinType = $(if ($os -eq 'Windows') { 'azureADJoined' } else { '' }); DeviceEnrollmentType = $(switch ($os) { 'Windows' { 'windowsAzureADJoin' } 'macOS' { 'appleBulkWithUser' } 'iOS' { 'appleBulkWithUser' } default { 'androidEnterpriseFullyManaged' } })
            ManagedDeviceOwnerType = 'company'; AutopilotEnrolled = ($os -eq 'Windows' -and $i -gt 12); IsEncrypted = ($compliant -or $os -ne 'Windows'); IsSupervised = ($os -eq 'iOS')
            LastSyncDateTime = Get-DemoDate ($rnd.NextDouble() * $(if ($i % 41 -eq 0) { 60 } else { 3 })); EnrolledDateTime = Get-DemoDate (30 + $rnd.Next(900))
            Manufacturer = $(switch ($os) { 'Windows' { Get-DemoPick @('Dell Inc.', 'Dell Inc.', 'Lenovo', 'Microsoft Corporation') } 'Android' { 'Samsung' } default { 'Apple' } })
            Model = $(switch ($os) { 'Windows' { Get-DemoPick @('Precision 3591', 'Latitude 7450', 'ThinkPad P16s', 'Surface Laptop 7') } 'macOS' { 'MacBook Pro (14-inch, 2024)' } 'iOS' { 'iPhone 16' } default { 'Galaxy XCover7' } })
            SerialNumber = 'FQ{0:D8}' -f ($i * 104729 % 100000000); AzureAdDeviceId = Get-DemoId '9b000000' $i; IntuneWorkloads = ''
        })
}
Write-Demo '09-intune-managed-devices' @($fleet)
Write-Demo '09-intune-summary-compliance' @($fleet | Group-Object { "$($_.OperatingSystem), $($_.ComplianceState)" } | ForEach-Object { @{ Name = $_.Name; Count = $_.Count } })
Write-Demo '09-intune-summary-windows-builds' @($fleet | Where-Object OperatingSystem -eq 'Windows' | Group-Object { $_.OSVersion } | ForEach-Object { @{ Name = $_.Name; Count = $_.Count } })
Write-Demo '09-intune-summary-os-agent-join' @($fleet | Group-Object { $_.OperatingSystem } | ForEach-Object { @{ Name = $_.Name; Count = $_.Count } })
$entraDevices = @($fleet | ForEach-Object {
        [ordered]@{ Id = Get-DemoId '9c000000' ([array]::IndexOf($fleet.ToArray(), $_) + 1); DeviceId = $_.AzureAdDeviceId; DisplayName = $_.DeviceName; OperatingSystem = $_.OperatingSystem; OperatingSystemVersion = $_.OSVersion; AccountEnabled = $true
            IsCompliant = ($_.ComplianceState -eq 'compliant'); IsManaged = $true; ApproximateLastSignInDateTime = $_.LastSyncDateTime; RegistrationDateTime = $_.EnrolledDateTime; ProfileType = 'RegisteredDevice'; ManagementType = 'MDM'
            EnrollmentType = $_.DeviceEnrollmentType; TrustType = $(if ($_.OperatingSystem -eq 'Windows') { 'AzureAd' } else { 'Workplace' }); JoinType = $(if ($_.OperatingSystem -eq 'Windows') { 'EntraJoined' } else { 'Registered' }); Stale = ([datetime]$_.LastSyncDateTime -lt $AsOf.AddDays(-45))
        }
    })
$entraDevices += @(1..9 | ForEach-Object { [ordered]@{ Id = Get-DemoId '9d000000' $_; DeviceId = Get-DemoId '9e000000' $_; DisplayName = "DESKTOP-$('{0:X5}' -f (40000 + $_ * 131))"; OperatingSystem = 'Windows'; OperatingSystemVersion = '10.0.19045.6456'; AccountEnabled = $true; IsCompliant = $null; IsManaged = $false; ApproximateLastSignInDateTime = Get-DemoDate (100 + $_ * 20); RegistrationDateTime = Get-DemoDate 900; ProfileType = 'RegisteredDevice'; ManagementType = $null; EnrollmentType = $null; TrustType = 'Workplace'; JoinType = 'Registered'; Stale = $true } })
Write-Demo '08-entra-devices' $entraDevices
Write-Demo '08-entra-devices-stale' @($entraDevices | Where-Object Stale)
Write-Demo '08-entra-devices-by-join-os' @($entraDevices | Group-Object { "$($_.JoinType) / $($_.OperatingSystem)" } | ForEach-Object { @{ Name = $_.Name; Count = $_.Count } })
Write-Demo '08-bitlocker-keys-by-device' @($fleet | Where-Object { $_.OperatingSystem -eq 'Windows' -and $_.IsEncrypted } | ForEach-Object { @{ DeviceId = $_.AzureAdDeviceId; DeviceName = $_.DeviceName; Keys = 1 } })
Write-Demo '08-bitlocker-keys-summary' @{ WindowsDevices = 228; WithKey = @($fleet | Where-Object { $_.OperatingSystem -eq 'Windows' -and $_.IsEncrypted }).Count }
Write-Demo '09-autopilot-devices' @($fleet | Where-Object AutopilotEnrolled | ForEach-Object { @{ SerialNumber = $_.SerialNumber; Manufacturer = $_.Manufacturer; Model = $_.Model; GroupTag = 'Standard'; EnrollmentState = 'enrolled'; LastContactedDateTime = $_.LastSyncDateTime; DeploymentProfileAssignmentStatus = 'assignedUnkownSyncState'; ManagedDeviceId = $_.Id; AzureActiveDirectoryDeviceId = $_.AzureAdDeviceId } })
Write-Demo '09-autopilot-profiles' @(@{ DisplayName = 'Fernquill Standard'; DeviceNameTemplate = 'FQ-%RAND:6%'; Assignments = 1 })
Write-Demo '09-apple-push-cert' @{ Present = $true; AppleIdentifier = "it-apple@$domain"; ExpirationDateTime = Get-DemoDate -24; LastModifiedDateTime = Get-DemoDate 341; TopicIdentifier = 'com.apple.mgmt.External.0d3e0f9a' }
Write-Demo '09-apple-vpp-tokens' @(@{ DisplayName = 'Fernquill Apps'; OrganizationName = 'Fernquill Engineering'; State = 'valid'; ExpirationDateTime = Get-DemoDate -190; LastSyncStatus = 'completed'; LastSyncDateTime = Get-DemoDate 0.5; DaysSinceLastSync = 0 })
Write-Demo '09-apple-ade-tokens' @(@{ TokenName = 'Fernquill Apple Business Manager'; AppleIdentifier = "it-apple@$domain"; TokenType = 'dep'; TokenExpirationDateTime = Get-DemoDate -75; LastSuccessfulSyncDateTime = Get-DemoDate 0.4; LastSyncErrorCode = 0 })
# The token's enrollment profiles, flags only as the collector writes them: the Mac profile creates a local
# administrator whose password Intune rotates (DEV-040).
Write-Demo '09-apple-ade-profiles' @(
    @{ TokenName = 'Fernquill Apple Business Manager'; Id = 'ade-mac'; DisplayName = 'Fernquill Macs'; Type = 'depMacOSEnrollmentProfile'; IsDefault = $true; HasAdminAccount = $true; HasPasswordRotation = $true; AutoRotationPeriodInDays = 30; RotateOnRetrieval = $true }
    @{ TokenName = 'Fernquill Apple Business Manager'; Id = 'ade-ios'; DisplayName = 'Fernquill iPhones'; Type = 'depIOSEnrollmentProfile'; IsDefault = $true }
)
# Macs are assigned to it (DEV-040 asks that a profile is in use).
Write-Demo '09-apple-ade-profile-devices' @(@{ TokenName = 'Fernquill Apple Business Manager'; ProfileId = 'ade-mac'; DisplayName = 'Fernquill Macs'; HasDevices = $true })
# Android Enterprise bound to managed Google Play and syncing (DEV-038), Intune the MDM authority (DEV-039), and the
# Company Portal branded with the organisation's name (UX-025).
Write-Demo '09-android-enterprise' @{ NotFound = $false; BindStatus = 'boundAndValidated'; LastAppSyncStatus = 'success'; LastAppSyncDateTime = Get-DemoDate 0.3; DaysSinceLastAppSync = 0; ManagedGooglePlayEnterpriseType = 'managedGoogleDomain'; LastModifiedDateTime = Get-DemoDate 200 }
Write-Demo '09-intune-mdm-authority' @{ MobileDeviceManagementAuthority = 'intune' }
Write-Demo '09-intune-branding' @(@{ Id = 'brand-default'; ProfileName = 'Default'; IsDefault = $true; HasDisplayName = $true; HasPrivacyUrl = $false; HasSupportPhone = $true; HasSupportEmail = $true })
# Two certificate connectors: the second has not been heard from for twelve days (DEV-024).
Write-Demo '09-certificate-connectors' @(
    @{ DisplayName = 'Certificate Connector'; MachineName = 'FQ-PKI01'; State = 'active'; LastConnectionDateTime = Get-DemoDate 0.01; DaysSinceLastConnection = 0; EnrolledDateTime = Get-DemoDate 500; ConnectorVersion = '6.2406.0.1001' }
    @{ DisplayName = 'Certificate Connector'; MachineName = 'FQ-PKI02'; State = 'inactive'; LastConnectionDateTime = Get-DemoDate 12; DaysSinceLastConnection = 12; EnrolledDateTime = Get-DemoDate 500; ConnectorVersion = '6.2301.1.0' }
)
# Intune's own roles: the help desk has Help Desk Operator over every device and user (DEV-026), the Mac team is
# scoped to its group. No multi-admin approval policy yet (DEV-025).
Write-Demo '09-intune-role-assignments' @(
    @{ Id = 'ra-helpdesk'; DisplayName = 'Help desk'; RoleName = 'Help Desk Operator'; RoleBuiltIn = $true; ScopeType = 'allDevicesAndLicensedUsers'; MemberGroups = 1; ScopeGroups = 0 }
    @{ Id = 'ra-mac'; DisplayName = 'Mac team'; RoleName = 'Policy and Profile manager'; RoleBuiltIn = $true; ScopeType = 'resourceScope'; MemberGroups = 1; ScopeGroups = 1 }
    @{ Id = 'ra-audit'; DisplayName = 'Auditors'; RoleName = 'Read Only Operator'; RoleBuiltIn = $true; ScopeType = 'allDevicesAndLicensedUsers'; MemberGroups = 1; ScopeGroups = 0 }
)
# The groups that hold them (DEV-047): the Mac team's is an ordinary group.
Write-Demo '09-intune-role-groups' @(
    @{ Id = (Get-DemoId 'e5000000' 30); Exists = $true; DisplayName = 'Intune Help Desk'; IsAssignableToRole = $false; IsManagementRestricted = $true; Roles = 'Help Desk Operator' }
    @{ Id = (Get-DemoId 'e5000000' 31); Exists = $true; DisplayName = 'Mac Team'; IsAssignableToRole = $false; IsManagementRestricted = $null; Roles = 'Policy and Profile manager' }
    @{ Id = (Get-DemoId 'e5000000' 32); Exists = $true; DisplayName = 'Intune Auditors'; IsAssignableToRole = $true; IsManagementRestricted = $null; Roles = 'Read Only Operator' }
)
Write-Demo '09-intune-scope-tags' @(@{ Id = '0'; DisplayName = 'Default'; IsBuiltIn = $true }, @{ Id = '1'; DisplayName = 'Mac'; IsBuiltIn = $false })
Write-Demo '09-intune-approval-policies' @()
Write-Demo '09-intune-mde-connector' @{ Id = 'fc780465-2017-40d4-a0c5-307022471b92'; PartnerState = 'enabled'; LastHeartbeatDateTime = Get-DemoDate 0.1; DaysSinceLastHeartbeat = 0; PartnerUnresponsivenessThresholdInDays = 7; WindowsDeviceBlockedOnMissingPartnerData = $false; WindowsEnabled = $true; MacEnabled = $true; LinuxEnabled = $null; IosEnabled = $true; AndroidEnabled = $true; MicrosoftDefenderForEndpointAttachEnabled = $false; IosMobileApplicationManagementEnabled = $true; AndroidMobileApplicationManagementEnabled = $true }
Write-Demo '09-intune-device-cleanup' @{ Enabled = $true; DeviceInactivityBeforeRetirementInDays = 90; Rules = @(@{ Id = 'r1'; DisplayName = 'All platforms'; PlatformType = 'all'; DeviceInactivityBeforeRetirementInDays = 90 }) }
Write-Demo '09-intune-settings' @{ SecureByDefault = $true }
Write-Demo '09-intune-comanagement' @{ CoManagedDevices = 0; Workloads = @() }
Write-Demo '09-intune-compliance-partners' @()
Write-Demo '09-intune-device-management-partners' @()
Write-Demo '09-intune-gpo-analytics' @()
Write-Demo '09-intune-windows-hello' @{ ReadAs = 'deviceEnrollmentWindowsHelloForBusinessConfiguration'; Present = $true; State = 'enabled' }
$restriction = { param([string] $Name, [string] $Type, [int] $Priority, [bool] $PersonalBlocked) [ordered]@{ Id = $Name; DisplayName = $Name; Type = $Type; Priority = $Priority; Assignments = 1; ConfigurationType = 'defaultPlatformRestrictions'; Targets = @('allUsers'); windowsPlatformBlocked = $false; windowsPersonalBlocked = $PersonalBlocked; macOSPlatformBlocked = $false; macOSPersonalBlocked = $PersonalBlocked; iosPlatformBlocked = $false; iosPersonalBlocked = $false; androidPlatformBlocked = $true; androidPersonalBlocked = $true; androidForWorkPlatformBlocked = $false; androidForWorkPersonalBlocked = $true } }
Write-Demo '09-intune-enrollment-restrictions' @((& $restriction 'All users and all devices' 'deviceEnrollmentPlatformRestrictionsConfiguration' 0 $true), @{ Id = 'limit'; DisplayName = 'Device limit'; Type = 'deviceEnrollmentLimitConfiguration'; Priority = 0; Assignments = 1; Limit = 5 }, @{ Id = 'esp'; DisplayName = 'Enrollment Status Page'; Type = 'windows10EnrollmentCompletionPageConfiguration'; Priority = 1; Assignments = 1; ShowInstallationProgress = $true })
Write-Demo '09-intune-compliance-policies' @(
    @{ Id = 'cp-win'; DisplayName = 'Windows - Baseline compliance'; Type = 'windows10CompliancePolicy'; CreatedDateTime = Get-DemoDate 700; LastModifiedDateTime = Get-DemoDate 40; Version = 7; Assignments = 1; DeviceThreatProtectionEnabled = $true; DeviceThreatProtectionRequiredSecurityLevel = 'low' }
    @{ Id = 'cp-mac'; DisplayName = 'macOS - Baseline compliance'; Type = 'macOSCompliancePolicy'; CreatedDateTime = Get-DemoDate 600; LastModifiedDateTime = Get-DemoDate 80; Version = 3; Assignments = 1; DeviceThreatProtectionEnabled = $false; DeviceThreatProtectionRequiredSecurityLevel = 'unavailable'; AdvancedThreatProtectionRequiredSecurityLevel = 'low' }
    @{ Id = 'cp-ios'; DisplayName = 'iOS - Baseline compliance'; Type = 'iosCompliancePolicy'; CreatedDateTime = Get-DemoDate 600; LastModifiedDateTime = Get-DemoDate 80; Version = 4; Assignments = 1; DeviceThreatProtectionEnabled = $false; DeviceThreatProtectionRequiredSecurityLevel = 'unavailable'; AdvancedThreatProtectionRequiredSecurityLevel = 'low' }
    @{ Id = 'cp-and'; DisplayName = 'Android - Fully managed'; Type = 'androidDeviceOwnerCompliancePolicy'; CreatedDateTime = Get-DemoDate 500; LastModifiedDateTime = Get-DemoDate 120; Version = 2; Assignments = 1; DeviceThreatProtectionEnabled = $false; DeviceThreatProtectionRequiredSecurityLevel = 'unavailable'; AdvancedThreatProtectionRequiredSecurityLevel = 'unavailable' }
)
$cps = { param([string] $Id, [string] $Name, [string] $Type, [hashtable] $Settings) foreach ($k in $Settings.Keys) { [ordered]@{ PolicyId = $Id; PolicyName = $Name; Type = $Type; Setting = $k; Value = $Settings[$k] } } }
Write-Demo '09-intune-compliance-policy-settings' @(
    (& $cps 'cp-win' 'Windows - Baseline compliance' 'windows10CompliancePolicy' @{ bitLockerEnabled = $true; secureBootEnabled = $true; codeIntegrityEnabled = $true; tpmRequired = $true; defenderEnabled = $true; antivirusRequired = $true; deviceThreatProtectionEnabled = $true; deviceThreatProtectionRequiredSecurityLevel = 'low'; osMinimumVersion = '10.0.22631' })
    (& $cps 'cp-mac' 'macOS - Baseline compliance' 'macOSCompliancePolicy' @{ systemIntegrityProtectionEnabled = $true; storageRequireEncryption = $true; firewallEnabled = $true; gatekeeperAllowedAppSource = 'macAppStoreAndIdentifiedDevelopers'; osMinimumVersion = '15.0' })
    (& $cps 'cp-ios' 'iOS - Baseline compliance' 'iosCompliancePolicy' @{ securityBlockJailbrokenDevices = $true; passcodeRequired = $true; passcodeBlockSimple = $true; passcodeMinimumLength = 6; passcodeMinutesOfInactivityBeforeLock = 5; passcodeMinutesOfInactivityBeforeScreenTimeout = 5; osMinimumVersion = '18.0'; advancedThreatProtectionRequiredSecurityLevel = 'low' })
    (& $cps 'cp-and' 'Android - Fully managed' 'androidDeviceOwnerCompliancePolicy' @{ securityBlockJailbrokenDevices = $true; passwordRequired = $true; storageRequireEncryption = $true })
)
Write-Demo '09-intune-config-profile-settings' @(
    @{ PolicyId = 'ring-broad'; PolicyName = 'Update ring - Broad'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineForQualityUpdatesInDays'; Value = 3 }
    @{ PolicyId = 'ring-broad'; PolicyName = 'Update ring - Broad'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineForFeatureUpdatesInDays'; Value = 7 }
    @{ PolicyId = 'ring-broad'; PolicyName = 'Update ring - Broad'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineGracePeriodInDays'; Value = 1 }
    @{ PolicyId = 'ring-pilot'; PolicyName = 'Update ring - Pilot'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineForQualityUpdatesInDays'; Value = 2 }
    @{ PolicyId = 'ring-pilot'; PolicyName = 'Update ring - Pilot'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineGracePeriodInDays'; Value = 1 }
)
# EP-014 judges the end of support against the time the checks run, not the demo's -AsOf, so the date is set some
# years after the later of the two: the demo profile stays in support whenever the demo is judged.
$supportFrom = $(if ($AsOf -gt [datetime]::UtcNow) { $AsOf } else { [datetime]::UtcNow })
Write-Demo '09-intune-feature-update-profiles' @(@{ Id = 'fu-25h2'; DisplayName = 'Windows 11 25H2'; FeatureUpdateVersion = 'Windows 11, version 25H2'; EndOfSupportDate = $supportFrom.AddYears(3).ToString('yyyy-MM-ddT00:00:00Z'); Assignments = 1 })
$profiles = @(
    @{ Id = 'sc-bl'; Name = 'Windows - BitLocker'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'endpointSecurityDiskEncryption'; TemplateDisplayName = 'BitLocker' }
    @{ Id = 'sc-fw'; Name = 'Windows - Firewall'; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityFirewall'; TemplateDisplayName = 'Windows Firewall' }
    @{ Id = 'sc-av'; Name = 'Windows - Defender Antivirus'; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus' }
    @{ Id = 'sc-asr'; Name = 'Windows - Attack surface reduction'; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAttackSurfaceReduction'; TemplateDisplayName = 'Attack Surface Reduction Rules' }
    @{ Id = 'sc-laps'; Name = 'Windows - LAPS'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'endpointSecurityAccountProtection'; TemplateDisplayName = 'Local admin password solution (Windows LAPS)' }
    @{ Id = 'sc-base'; Name = 'Security baseline for Windows'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'baseline'; TemplateDisplayName = 'Security Baseline for Windows 10 and later' }
    @{ Id = 'sc-mde'; Name = 'Defender for Endpoint baseline'; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'baseline'; TemplateDisplayName = 'Microsoft Defender for Endpoint Security Baseline' }
    @{ Id = 'sc-office'; Name = 'Office - Macros from the internet'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'none'; TemplateDisplayName = $null }
    @{ Id = 'sc-whfb'; Name = 'Windows - Hello for Business'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'none'; TemplateDisplayName = $null }
    @{ Id = 'sc-mac-fv'; Name = 'macOS - FileVault'; Platforms = 'macOS'; Technologies = 'mdm,appleRemoteManagement'; TemplateFamily = 'none'; TemplateDisplayName = $null }
    @{ Id = 'sc-mac-sec'; Name = 'macOS - Gatekeeper and firewall'; Platforms = 'macOS'; Technologies = 'mdm,appleRemoteManagement'; TemplateFamily = 'none'; TemplateDisplayName = $null }
    @{ Id = 'sc-mac-sso'; Name = 'macOS - Enterprise SSO'; Platforms = 'macOS'; Technologies = 'mdm,appleRemoteManagement'; TemplateFamily = 'none'; TemplateDisplayName = $null }
    @{ Id = 'sc-ios-sso'; Name = 'iOS - Enterprise SSO'; Platforms = 'iOS'; Technologies = 'mdm,appleRemoteManagement'; TemplateFamily = 'none'; TemplateDisplayName = $null }
    @{ Id = 'sc-mac-upd'; Name = 'macOS - Software updates'; Platforms = 'macOS'; Technologies = 'mdm,appleRemoteManagement'; TemplateFamily = 'none'; TemplateDisplayName = $null }
    @{ Id = 'sc-appctl'; Name = 'Windows - App Control for Business'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'endpointSecurityApplicationControl'; TemplateDisplayName = 'App Control for Business' }
)
Write-Demo '09-intune-config-profiles-settings-catalog' (@($profiles | ForEach-Object { $_ + @{ SettingCount = 4 + $rnd.Next(20); CreatedDateTime = Get-DemoDate 500; LastModifiedDateTime = Get-DemoDate (10 + $rnd.Next(200)); Assignments = 1; Targets = @('group') } }) + @(
        # Removable storage (EP-048) and Endpoint Privilege Management (EP-050), each assigned.
        @{ Id = 'sc-usb'; Name = 'Windows - Removable storage'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'none'; TemplateDisplayName = $null; SettingCount = 1; CreatedDateTime = Get-DemoDate 300; LastModifiedDateTime = Get-DemoDate 90; Assignments = 1; Targets = @('group') }
        @{ Id = 'sc-epm-set'; Name = 'Windows - Elevation settings'; Platforms = 'windows10'; Technologies = 'endpointPrivilegeManagement'; TemplateFamily = 'endpointSecurityEndpointPrivilegeManagement'; TemplateDisplayName = 'Elevation settings policy'; SettingCount = 3; CreatedDateTime = Get-DemoDate 120; LastModifiedDateTime = Get-DemoDate 60; Assignments = 1; Targets = @('group') }
        # A policy left from the Configuration Manager days: one target is a collection and the other a kind the
        # collector does not know, so whom it reaches is not known (Get-PostureIntuneReach). It adds an exclusion from
        # the attack surface reduction rules, which leaves EP-009 with no answer, and turns removable drive scanning on,
        # which cannot save EP-026: the AI brief shows a cause group and a Rows not judged line.
        @{ Id = 'sc-comgmt'; Name = 'Windows - Co-management leftovers'; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'none'; TemplateDisplayName = $null; SettingCount = 2; CreatedDateTime = Get-DemoDate 900; LastModifiedDateTime = Get-DemoDate 400; Assignments = 2; Targets = @('configurationManagerCollection', 'unknown') }
        @{ Id = 'sc-epm-rules'; Name = 'Windows - Elevation rules'; Platforms = 'windows10'; Technologies = 'endpointPrivilegeManagement'; TemplateFamily = 'endpointSecurityEndpointPrivilegeManagement'; TemplateDisplayName = 'Elevation rules policy'; SettingCount = 4; CreatedDateTime = Get-DemoDate 120; LastModifiedDateTime = Get-DemoDate 30; Assignments = 1; Targets = @('group') }
    ))
# No unassigned policy carries device control or Disable Local Admin Merge (EP-048, EP-049).
Write-Demo '09-intune-unassigned-policy-settings' @()
# An older Defender for Endpoint baseline made from a template (an intent), still assigned: it blocks Office apps
# creating child processes, as the attack surface reduction policy does, and leaves credential stealing to the device.
# The collector keeps only an intent's ASR settings (EP-008).
Write-Demo '09-intune-intents' @(
    [ordered]@{ Id = 'in-mde-2020'; DisplayName = 'Defender for Endpoint baseline (2020)'; TemplateId = 'tpl-mde-6'; TemplateDisplayName = 'Microsoft Defender for Endpoint baseline'; TemplateType = 'advancedThreatProtectionSecurityBaseline'; TemplateSubtype = 'none'; IsAssigned = $true; LastModifiedDateTime = Get-DemoDate 400; Assignments = 1; Targets = @('group'); SettingCount = 212 }
)
Write-Demo '09-intune-intent-settings' @(
    [ordered]@{ IntentId = 'in-mde-2020'; IntentName = 'Defender for Endpoint baseline (2020)'; DefinitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderOfficeAppsLaunchChildProcessType'; Value = 'block' }
    [ordered]@{ IntentId = 'in-mde-2020'; IntentName = 'Defender for Endpoint baseline (2020)'; DefinitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderOfficeAppsLaunchChildProcess'; Value = 'enable' }
    [ordered]@{ IntentId = 'in-mde-2020'; IntentName = 'Defender for Endpoint baseline (2020)'; DefinitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderPreventCredentialStealingType'; Value = 'userDefined' }
)
# The two update rings whose settings 09-intune-config-profile-settings holds. The collector reads both policy lists on
# beta and says so beside each (Invoke-PostureIntuneCollection).
Write-Demo '09-intune-config-profiles-templates' @(
    @{ Id = 'ring-broad'; DisplayName = 'Update ring - Broad'; Type = 'windowsUpdateForBusinessConfiguration'; CreatedDateTime = Get-DemoDate 400; LastModifiedDateTime = Get-DemoDate 60; Assignments = 1 }
    @{ Id = 'ring-pilot'; DisplayName = 'Update ring - Pilot'; Type = 'windowsUpdateForBusinessConfiguration'; CreatedDateTime = Get-DemoDate 400; LastModifiedDateTime = Get-DemoDate 60; Assignments = 1 }
)
Write-Demo '09-intune-compliance-policies-summary' ([ordered]@{ ApiVersion = 'beta'; Rows = 4 })
Write-Demo '09-intune-config-profiles-templates-summary' ([ordered]@{ ApiVersion = 'beta'; Rows = 2 })
$set = { param([string] $Policy, [string] $Id, [string] $Value) $p = @($profiles | Where-Object Id -eq $Policy)[0]; [ordered]@{ PolicyId = $p.Id; PolicyName = $p.Name; TemplateFamily = $p.TemplateFamily; TemplateDisplayName = $p.TemplateDisplayName; Platforms = $p.Platforms; SettingDefinitionId = $Id; Value = $Value; Secret = $false } }
$asrIds = 'blockabuseofexploitedvulnerablesigneddrivers', 'blockadobereaderfromcreatingchildprocesses', 'blockallofficeapplicationsfromcreatingchildprocesses', 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem', 'blockexecutablecontentfromemailclientandwebmail', 'blockexecutionofpotentiallyobfuscatedscripts', 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent', 'blockofficeapplicationsfromcreatingexecutablecontent', 'blockofficeapplicationsfrominjectingcodeintootherprocesses', 'blockofficecommunicationappfromcreatingchildprocesses', 'blockpersistencethroughwmieventsubscription', 'blockprocesscreationsfrompsexecandwmicommands', 'blockuntrustedunsignedprocessesthatrunfromusb', 'blockwin32apicallsfromofficemacros', 'useadvancedprotectionagainstransomware'
$settings = @(
    (& $set 'sc-bl' 'device_vendor_msft_bitlocker_requiredeviceencryption' 'device_vendor_msft_bitlocker_requiredeviceencryption_1')
    (& $set 'sc-bl' 'device_vendor_msft_bitlocker_encryptionmethodbydrivetype_encryptionmethodwithxtsosdropdown_name' 'device_vendor_msft_bitlocker_encryptionmethodbydrivetype_encryptionmethodwithxtsosdropdown_name_7')
    (& $set 'sc-bl' 'device_vendor_msft_bitlocker_allowwarningforotherdiskencryption' 'device_vendor_msft_bitlocker_allowwarningforotherdiskencryption_0')
    (& $set 'sc-bl' 'device_vendor_msft_bitlocker_systemdrivesrequirestartupauthentication' 'device_vendor_msft_bitlocker_systemdrivesrequirestartupauthentication_1')
    (& $set 'sc-bl' 'device_vendor_msft_bitlocker_systemdrivesrequirestartupauthentication_configuretpmusagedropdown_name' 'device_vendor_msft_bitlocker_systemdrivesrequirestartupauthentication_configuretpmusagedropdown_name_1')
    (& $set 'sc-bl' 'device_vendor_msft_bitlocker_systemdrivesrecoveryoptions_osrequireactivedirectorybackup_name' 'device_vendor_msft_bitlocker_systemdrivesrecoveryoptions_osrequireactivedirectorybackup_name_1')
    (& $set 'sc-fw' 'vendor_msft_firewall_mdmstore_domainprofile_enablefirewall' 'vendor_msft_firewall_mdmstore_domainprofile_enablefirewall_true')
    (& $set 'sc-fw' 'vendor_msft_firewall_mdmstore_privateprofile_enablefirewall' 'vendor_msft_firewall_mdmstore_privateprofile_enablefirewall_true')
    (& $set 'sc-fw' 'vendor_msft_firewall_mdmstore_publicprofile_enablefirewall' 'vendor_msft_firewall_mdmstore_publicprofile_enablefirewall_true')
    (& $set 'sc-laps' 'device_vendor_msft_laps_policies_backupdirectory' 'device_vendor_msft_laps_policies_backupdirectory_1')
    (& $set 'sc-laps' 'device_vendor_msft_laps_policies_postauthenticationactions' 'device_vendor_msft_laps_policies_postauthenticationactions_3')
    (& $set 'sc-laps' 'device_vendor_msft_laps_policies_automaticaccountmanagementenabled' 'device_vendor_msft_laps_policies_automaticaccountmanagementenabled_true')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring' 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_allowcloudprotection' 'device_vendor_msft_policy_config_defender_allowcloudprotection_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_puaprotection' 'device_vendor_msft_policy_config_defender_puaprotection_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_submitsamplesconsent' 'device_vendor_msft_policy_config_defender_submitsamplesconsent_3')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_schedulescanday' 'device_vendor_msft_policy_config_defender_schedulescanday_0')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_enablenetworkprotection' 'device_vendor_msft_policy_config_defender_enablenetworkprotection_1')
    # The rest of the antivirus policy, as an organisation half way through it: scanning and cloud protection are
    # set, removable drives and network files are not, and local administrators can still add exclusions.
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_allowarchivescanning' 'device_vendor_msft_policy_config_defender_allowarchivescanning_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_allowemailscanning' 'device_vendor_msft_policy_config_defender_allowemailscanning_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_allowscriptscanning' 'device_vendor_msft_policy_config_defender_allowscriptscanning_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_allowbehaviormonitoring' 'device_vendor_msft_policy_config_defender_allowbehaviormonitoring_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_realtimescandirection' 'device_vendor_msft_policy_config_defender_realtimescandirection_0')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_cloudblocklevel' 'device_vendor_msft_policy_config_defender_cloudblocklevel_2')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_cloudextendedtimeout' '50')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_checkforsignaturesbeforerunningscan' 'device_vendor_msft_policy_config_defender_checkforsignaturesbeforerunningscan_1')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_signatureupdateinterval' '4')
    (& $set 'sc-av' 'device_vendor_msft_policy_config_defender_daystoretaincleanedmalware' '30')
    (& $set 'sc-av' 'vendor_msft_defender_configuration_tamperprotection_options' 'vendor_msft_defender_configuration_tamperprotection_options_0')
    (& $set 'sc-whfb' "device_vendor_msft_passportforwork_$($tenantId)_policies_usepassportforwork" "device_vendor_msft_passportforwork_$($tenantId)_policies_usepassportforwork_true")
    (& $set 'sc-office' 'user_vendor_msft_policy_config_word16v2~policy~l_microsoftofficeword~l_wordoptions~l_security~l_trustcenter_l_blockmacroexecutionfrominternet' 'user_vendor_msft_policy_config_word16v2~policy~l_microsoftofficeword~l_wordoptions~l_security~l_trustcenter_l_blockmacroexecutionfrominternet_1')
    (& $set 'sc-office' 'user_vendor_msft_policy_config_excel16v2~policy~l_microsoftofficeexcel~l_excelsoptions~l_security~l_trustcenter_l_blockmacroexecutionfrominternet' 'user_vendor_msft_policy_config_excel16v2~policy~l_microsoftofficeexcel~l_excelsoptions~l_security~l_trustcenter_l_blockmacroexecutionfrominternet_1')
    (& $set 'sc-mac-fv' 'com.apple.mcx.filevault2_enable' 'com.apple.mcx.filevault2_enable_0')
    (& $set 'sc-mac-fv' 'com.apple.security.fderecoverykeyescrow_location' 'Intune')
    (& $set 'sc-mac-sec' 'com.apple.systempolicy.control_enableassessment' 'com.apple.systempolicy.control_enableassessment_true')
    (& $set 'sc-mac-sec' 'com.apple.security.firewall_enablefirewall' 'com.apple.security.firewall_enablefirewall_true')
    (& $set 'sc-mac-sso' 'com.apple.extensiblesso_extensionidentifier' 'com.microsoft.CompanyPortalMac.ssoextension')
    (& $set 'sc-ios-sso' 'com.apple.extensiblesso_extensionidentifier' 'com.microsoft.azureauthenticator.ssoextension')
    # A declarative software update declaration for macOS: the target version is a setting inside its group (EP-034).
    (& $set 'sc-mac-upd' 'enforcement_targetosversion' '15.6')
    # App Control for Business with the built-in controls, enforced (EP-036). The ids are those Microsoft's Zero Trust
    # tests match (verify on a live policy).
    (& $set 'sc-appctl' 'device_vendor_msft_policy_config_applicationcontrol_policies_{policyguid}_policiesoptions' 'device_vendor_msft_policy_config_applicationcontrol_policies_{policyguid}_policiesoptions_built_in_controls_selected')
    (& $set 'sc-appctl' 'device_vendor_msft_policy_config_applicationcontrol_enable_app_control' 'device_vendor_msft_policy_config_applicationcontrol_enable_app_control_enabled')
)
$asrMode = @{ blockwin32apicallsfromofficemacros = 'audit'; blockprocesscreationsfrompsexecandwmicommands = 'audit' }
$settings += @($asrIds | ForEach-Object { & $set 'sc-asr' "device_vendor_msft_policy_config_defender_attacksurfacereductionrules_$_" "device_vendor_msft_policy_config_defender_attacksurfacereductionrules_$($_)_$(if ($asrMode.ContainsKey($_)) { $asrMode[$_] } else { 'block' })" })
$settings += [ordered]@{ PolicyId = 'sc-usb'; PolicyName = 'Windows - Removable storage'; TemplateFamily = 'none'; TemplateDisplayName = $null; Platforms = 'windows10'; SettingDefinitionId = 'device_vendor_msft_policy_config_storage_removablediskdenywriteaccess'; Value = 'device_vendor_msft_policy_config_storage_removablediskdenywriteaccess_1'; Secret = $false }
$coMgmt = { param([string] $Id, [string] $Value) [ordered]@{ PolicyId = 'sc-comgmt'; PolicyName = 'Windows - Co-management leftovers'; TemplateFamily = 'none'; TemplateDisplayName = $null; Platforms = 'windows10'; SettingDefinitionId = $Id; Value = $Value; Secret = $false } }
$settings += (& $coMgmt 'device_vendor_msft_policy_config_defender_attacksurfacereductiononlyexclusions' 'C:\Tools\PlotServer\plotsrv.exe')
$settings += (& $coMgmt 'device_vendor_msft_policy_config_defender_allowfullscanremovabledrivescanning' 'device_vendor_msft_policy_config_defender_allowfullscanremovabledrivescanning_1')
Write-Demo '09-intune-policy-settings' $settings
Write-Demo '09-intune-apps' @(@{ DisplayName = 'Microsoft 365 Apps for enterprise'; Type = 'officeSuiteApp'; Assignments = 1 }, @{ DisplayName = 'Company Portal'; Type = 'iosStoreApp'; Assignments = 1 }, @{ DisplayName = 'AutoCAD 2026'; Type = 'win32LobApp'; Assignments = 1 })
Write-Demo '09-intune-app-protection-policies' @(
    @{ Id = 'app-ios'; DisplayName = 'iOS - Protect work data'; Type = 'iosManagedAppProtection'; Assignments = 1; IsAssigned = $true; PinRequired = $true; FingerprintBlocked = $false; FaceIdBlocked = $false }
    @{ Id = 'app-and'; DisplayName = 'Android - Protect work data'; Type = 'androidManagedAppProtection'; Assignments = 1; IsAssigned = $true; PinRequired = $true; FingerprintBlocked = $false; FaceIdBlocked = $false }
)
# Both check access again after 30 minutes and block when the person can no longer sign in (EP-039, EP-040).
Write-Demo '09-intune-app-protection-access' @(
    @{ Id = 'app-ios'; DisplayName = 'iOS - Protect work data'; Platform = 'ios'; IsAssigned = $true; PinRequired = $true; OrganizationalCredentialsRequired = $false; PeriodOnlineBeforeAccessCheck = 'PT30M'; AppActionIfUnableToAuthenticateUser = 'block' }
    @{ Id = 'app-and'; DisplayName = 'Android - Protect work data'; Platform = 'android'; IsAssigned = $true; PinRequired = $true; OrganizationalCredentialsRequired = $false; PeriodOnlineBeforeAccessCheck = 'PT30M'; AppActionIfUnableToAuthenticateUser = 'block' }
)
# And block on a jailbroken or rooted device (EP-051).
Write-Demo '09-intune-app-protection-device-conditions' @(
    @{ Id = 'app-ios'; DisplayName = 'iOS - Protect work data'; Platform = 'ios'; IsAssigned = $true; DeviceComplianceRequired = $true; AppActionIfDeviceComplianceRequired = 'block' }
    @{ Id = 'app-and'; DisplayName = 'Android - Protect work data'; Platform = 'android'; IsAssigned = $true; DeviceComplianceRequired = $true; AppActionIfDeviceComplianceRequired = 'block'; RequiredAndroidSafetyNetDeviceAttestationType = 'basicIntegrityAndDeviceCertification'; AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'block' }
)
# A strong PIN, work data kept in managed apps and encrypted, minimum versions and offline limits (EP-058 to EP-060,
# EP-062 to EP-064), and a block above a Low device threat level (EP-061, EP-065).
Write-Demo '09-intune-app-protection-settings' @(
    @{ Id = 'app-ios'; DisplayName = 'iOS - Protect work data'; Platform = 'ios'; IsAssigned = $true; PinRequired = $true; SimplePinBlocked = $true; MinimumPinLength = 6; MaximumPinRetries = 5; AllowedOutboundDataTransferDestinations = 'managedApps'; AllowedOutboundClipboardSharingLevel = 'managedAppsWithPasteIn'; SaveAsBlocked = $true; DataBackupBlocked = $true; MinimumRequiredOsVersion = '17.6'; MinimumRequiredAppVersion = '4.2400.0'; PeriodOfflineBeforeAccessCheck = 'PT12H'; PeriodOfflineBeforeWipeIsEnforced = 'P90D'; AppDataEncryptionType = 'whenDeviceLocked' }
    @{ Id = 'app-and'; DisplayName = 'Android - Protect work data'; Platform = 'android'; IsAssigned = $true; PinRequired = $true; SimplePinBlocked = $true; MinimumPinLength = 6; MaximumPinRetries = 5; AllowedOutboundDataTransferDestinations = 'managedApps'; AllowedOutboundClipboardSharingLevel = 'managedAppsWithPasteIn'; SaveAsBlocked = $true; DataBackupBlocked = $true; MinimumRequiredOsVersion = '13.0'; MinimumRequiredAppVersion = '4.2400.0'; PeriodOfflineBeforeAccessCheck = 'PT12H'; PeriodOfflineBeforeWipeIsEnforced = 'P90D'; EncryptAppData = $true; DisableAppEncryptionIfDeviceEncryptionIsEnabled = $false; ScreenCaptureBlocked = $true }
)
Write-Demo '09-intune-app-protection-threat' @(
    @{ Id = 'app-ios'; DisplayName = 'iOS - Protect work data'; Platform = 'ios'; IsAssigned = $true; MaximumAllowedDeviceThreatLevel = 'low'; MobileThreatDefenseRemediationAction = 'block' }
    @{ Id = 'app-and'; DisplayName = 'Android - Protect work data'; Platform = 'android'; IsAssigned = $true; MaximumAllowedDeviceThreatLevel = 'low'; MobileThreatDefenseRemediationAction = 'block' }
)

# --- Defender ----------------------------------------------------------------------------------------------------------------
$windows = @($fleet | Where-Object OperatingSystem -eq 'Windows')
Write-Demo 'def-01-devices' @($fleet | Where-Object { $_.OperatingSystem -in 'Windows', 'macOS' } | ForEach-Object { [ordered]@{ DeviceId = $_.Id; DeviceName = $_.DeviceName; OSPlatform = $(if ($_.OperatingSystem -eq 'Windows') { 'Windows11' } else { 'macOS' }); OSVersionInfo = $_.OSVersion; OnboardingStatus = 'Onboarded'; SensorHealthState = $(if (Test-DemoChance 0.02) { 'Inactive' } else { 'Active' }); ExposureLevel = Get-DemoPick @('Low', 'Low', 'Medium', 'Medium', 'High'); MachineGroup = 'Fernquill'; JoinType = 'AzureADJoined'; AadDeviceId = $_.AzureAdDeviceId; IsAzureADJoined = 1; DeviceType = 'Workstation'; LastSeen = $_.LastSyncDateTime } })
Write-Demo 'def-01-devices-summary' @{ Devices = 252; RowsExpected = 252; RowsRead = 252; Truncated = $false; Onboarded = 252; Active = 248 }
Write-Demo 'def-02-av-state' @($windows | ForEach-Object { [ordered]@{ DeviceId = $_.Id; DeviceName = $_.DeviceName; OSPlatform = 'Windows11'; AvMode = '0'; AvIsSignatureUpToDate = $(if (Test-DemoChance 0.03) { 'False' } else { 'True' }); AvIsEngineUpToDate = 'True'; AvIsPlatformUpToDate = 'True'; AvSignatureVersion = '1.441.112.0'; LastSeen = $_.LastSyncDateTime } })
Write-Demo 'def-02-av-state-summary' @{ Devices = $windows.Count; RowsExpected = $windows.Count; RowsRead = $windows.Count; Truncated = $false; ByMode = @(@{ Name = '0'; Count = $windows.Count }); SignatureOutOfDate = 6 }
$config = { param([string] $Id, [string] $Name, [string] $Cat, [string] $Sub, [int] $Compliant) [ordered]@{ ConfigurationId = $Id; ConfigurationName = $Name; Category = $Cat; Subcategory = $Sub; Impact = 5; Devices = $windows.Count; Compliant = $Compliant; CompliantPct = [math]::Round(100 * $Compliant / $windows.Count, 1) } }
Write-Demo 'def-03-secure-config' @(
    (& $config 'scid-91' 'Turn on Tamper Protection' 'Security controls' 'Antivirus' 226)
    (& $config 'scid-2010' 'Turn on real-time protection' 'Security controls' 'Antivirus' 228)
    (& $config 'scid-2011' 'Turn on cloud-delivered protection' 'Security controls' 'Antivirus' 228)
    (& $config 'scid-96' 'Turn on network protection' 'Security controls' 'Network protection' 221)
    (& $config 'scid-2500' 'Block execution of potentially obfuscated scripts' 'Security controls' 'Attack Surface Reduction' 219)
    (& $config 'scid-2501' 'Block credential stealing from the Windows local security authority subsystem' 'Security controls' 'Attack Surface Reduction' 224)
    (& $config 'scid-2502' 'Block Win32 API calls from Office macros' 'Security controls' 'Attack Surface Reduction' 0)
    (& $config 'scid-2503' 'Block process creations originating from PSExec and WMI commands' 'Security controls' 'Attack Surface Reduction' 0)
    (& $config 'scid-2504' 'Block executable content from email client and webmail' 'Security controls' 'Attack Surface Reduction' 222)
)
Write-Demo 'def-04-vulnerabilities-summary' @{ CriticalCves = 4; DevicesWithCriticalCves = 9; CriticalCvesOver30d = 1; DevicesWithCriticalCvesOver30d = 2; DevicesAssessed = $windows.Count }
# Outbound mail from the onmicrosoft.com domain, read because the tenant holds Defender for Office 365 Plan 2: no
# day in the last 14 reached 100 messages (EM-044).
Write-Demo 'def-07-onmicrosoft-outbound' @{ Days = 14; Threshold = 100; Rows = @() }
# Exposure management and linked accounts (EP-041 to EP-043, ID-082): one kind of critical asset waits for a decision.
Write-Demo 'def-08-critical-asset-approvals' @{ Rows = @(@{ Classification = 'Virtualization server'; PendingApproval = 1 }) }
# Beside each empty answer, the nodes of each kind its query reads and how many carry each key it reads: every one.
$carried = { param([string] $Kind, [int] $Nodes, [string[]] $Key) @($Key | ForEach-Object { [ordered]@{ Kind = $Kind; Key = $_; Nodes = $Nodes; WithKey = $Nodes } }) }
$criticalKey = { & $carried 'user' $members.Count 'rawData.criticalityLevel.criticalityLevel' }
Write-Demo 'def-09-exposed-devices' @{ WindowDays = 7; NodeKeys = @(& $carried 'device' $windows.Count 'rawData.exposureScore', 'rawData.highRiskVulnerabilityInsights'); Rows = @() }
Write-Demo 'def-10-critical-credentials' @{ NodeKeys = @(& $carried 'device' $windows.Count 'rawData.hasGuardMisconfigurations') + @(& $criticalKey); Rows = @() }
Write-Demo 'def-11-linked-accounts' @{ Rows = @() }
# Devices with critical credentials (EP-056, EP-057): none. Defender also sees two printers, which take
# no sensor, and a visitor's laptop that comes and goes (EP-055).
Write-Demo 'def-15-shared-credentials' @{ NodeKeys = @(& $criticalKey); Rows = @() }
Write-Demo 'def-16-critical-credentials-tpm' @{ NodeKeys = @(& $criticalKey); Rows = @() }
Write-Demo 'def-14-discovered-devices' @{ WindowDays = 7; Rows = @(
        [ordered]@{ OnboardingStatus = 'Onboarded'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; IsExcluded = $false; IsTransient = $false; Devices = $windows.Count }
        [ordered]@{ OnboardingStatus = 'Unsupported'; OSPlatform = 'Other'; DeviceType = 'Printer'; IsExcluded = $false; IsTransient = $false; Devices = 2 }
        [ordered]@{ OnboardingStatus = 'Can be onboarded'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; IsExcluded = $false; IsTransient = $true; Devices = 1 }
    )
}
# What became of what Defender found (EP-052 to EP-054): nothing is left over.
Write-Demo 'def-12-identity-alerts' ([ordered]@{ WindowDays = 30; StaleDays = 7; Open = 2; CompromisedNotRemediated = 0; CompromisedOverDay = 0; CompromisedAgeUnknown = 0; CompromisedInProgress = 0; CompromisedUnknown = 0; Raised = 12; Classified = 11; ClassifiedUnknown = 0; Stale = 0; StaleUnknown = 0 })
Write-Demo 'def-13-mail-incidents' ([ordered]@{ WindowDays = 30; StaleHours = 24; Open = 1; Stale = 0; Unknown = 0 })
Write-Demo 'def-05-incidents-summary' @{ Active = 3; OpenOver7Days = 1; OpenOver7DaysUnassigned = 0; BySeverity = @(@{ Name = 'Medium'; Count = 2 }, @{ Name = 'Low'; Count = 1 }) }
# Seven open alerts, none of them high and untriaged for a day, and no investigation stuck (EP-037, EP-038).
Write-Demo 'def-08-alerts-summary' ([ordered]@{ Open = 7; WindowHours = 24; HighNotTriaged = 0; HighNotTriagedUnknown = 0; EndpointActionsWaiting = 0; EndpointActionsUnfinished = 0; EndpointActionsUnknown = 0; Groups = @() })
Write-Demo 'def-05-incidents-weekly' @{ Weeks = @(for ($w = 11; $w -ge 0; $w--) { @{ WeekStart = $AsOf.AddDays(-7 * $w - (([int]$AsOf.DayOfWeek + 6) % 7)).ToString('yyyy-MM-dd'); Total = 2 + $rnd.Next(7); High = $(if ($w -in 9, 4) { 1 } else { 0 }) } }) }
$controls = @(
    @('Ensure all users can complete multifactor authentication', 'Identity', 9, 9, 'Completed'), @('Require MFA for administrative roles', 'Identity', 10, 10, 'Completed'), @('Block legacy authentication', 'Identity', 8, 8, 'Completed')
    @('Enable Microsoft Entra ID Identity Protection sign-in risk policies', 'Identity', 7, 0, 'Default'), @('Enable Microsoft Entra ID Identity Protection user risk policies', 'Identity', 7, 0, 'Default'), @('Use least privileged administrative roles', 'Identity', 1, 1, 'Completed')
    @('Ensure Administrative accounts are separate and cloud-only', 'Identity', 1, 0.5, 'Default'), @('Turn on Microsoft Defender for Cloud Apps app governance', 'Apps', 3, 0, 'Default'), @('Create Safe Links policies for email messages', 'Apps', 9, 9, 'Completed')
    @('Create zero-hour auto purge policies for malware', 'Apps', 5, 5, 'Completed'), @('Set the email bulk complaint level threshold to be 6 or lower', 'Apps', 1, 0, 'Default'), @('Enable impersonated user protection', 'Apps', 3, 3, 'Completed')
    @('Block Win32 API calls from Office macros', 'Device', 9, 0, 'Default'), @('Block process creations originating from PSExec and WMI commands', 'Device', 9, 0, 'Default'), @('Turn on Tamper Protection', 'Device', 9, 8.9, 'Completed')
    @('Update Microsoft Edge to the latest version', 'Device', 7, 6.2, 'Default'), @('Disable SMBv1', 'Device', 9, 9, 'Completed'), @('Set Account lockout threshold to 1-10 invalid login attempts', 'Device', 7, 7, 'Completed')
    @('Ensure DLP policies are enabled for Microsoft Teams', 'Data', 4, 0, 'Default'), @('Apply sensitivity labels automatically', 'Data', 4, 0, 'Default'), @('Restrict anonymous users from joining meetings', 'Apps', 1, 0, 'Default')
)
$rank = 0
Write-Demo 'def-06-secure-score-controls' @($controls | ForEach-Object { $rank++; [ordered]@{ Id = "control-$rank"; Title = $_[0]; Category = $_[1]; MaxScore = $_[2]; Score = $_[3]; ImplementationCost = Get-DemoPick @('Low', 'Moderate'); UserImpact = 'Low'; ActionType = 'Config'; Tier = 'Core'; Rank = $rank; State = $_[4]; Remediation = 'See the action in Microsoft Defender.'; ActionUrl = 'https://security.microsoft.com/securescore?viewid=actions' } })
# Ninety days of daily scores: a slow climb, with the last fortnight flat. Nothing was undone (OP-009 passes).
Write-Demo 'def-06-secure-score-history' @(0..89 | ForEach-Object { [ordered]@{ Date = Get-DemoDate ($_ + 0.5); CurrentScore = [Math]::Round(612.4 - [Math]::Max(0, $_ - 14) * 0.62, 1); MaxScore = 878 } })
Write-Demo 'def-06-secure-score' @{ Present = $true; CreatedDateTime = Get-DemoDate 0.5; CurrentScore = 612.4; MaxScore = 878; LicensedUserCount = 384; ActiveUserCount = 371; ByCategory = @{ Identity = 74.2; Device = 69.8; Apps = 66.1; Data = 31.0 }; AverageComparativeScores = @(@{ Basis = 'AllTenants'; AverageScore = 48.3 }, @{ Basis = 'TotalSeats'; AverageScore = 52.9 }) }

# --- Exchange Online, mail DNS, Defender for Office 365 ----------------------------------------------------------------------------
Write-Demo 'dns-01-mail-records' @(
    @{ Domain = $domain; MX = 'fernquill-example.mail.protection.outlook.com'; SPF = 'v=spf1 include:spf.protection.outlook.com -all'; DMARC = "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@$domain"; MTASTS = ''; TLSRPT = '' }
)
Write-Demo 'exo-01-audit-config' @{ UnifiedAuditLogIngestionEnabled = $true; UnifiedAuditLogFirstOptInDate = '2019-03-05T00:00:00Z'; AdminAuditLogEnabled = $true }
Write-Demo 'exo-01-orgconfig' @{ Name = $initial; RejectDirectSend = $false; OAuth2ClientProfileEnabled = $true; DefaultAuthenticationPolicy = 'Block Basic Auth'; AuditDisabled = $false; IsDehydrated = $false; SendFromAliasEnabled = $true; MailTipsAllTipsEnabled = $true; MailTipsExternalRecipientsTipsEnabled = $true; MailTipsLargeAudienceThreshold = 25; AutoExpandingArchiveEnabled = $true; EwsEnabled = $null; ActivityBasedAuthenticationTimeoutEnabled = $true; ActivityBasedAuthenticationTimeoutInterval = '06:00:00'; ArcTrustedSealers = $null; SmtpClientAuthenticationDisabled = $null; CustomerLockboxEnabled = $true; DelayedDelicensingEnabledState = 'Enabled: False' }
Write-Demo 'exo-01-arc-config' @{ Identity = 'default'; ArcTrustedSealers = $null }
Write-Demo 'exo-01-transport-config' @{ SmtpClientAuthenticationDisabled = $true; ExternalPostmasterAddress = $null; MaxRecipientEnvelopeLimit = '500'; DSNConversionMode = 'UseExchangeDSNs' }
Write-Demo 'exo-01-auth-policies' @(@{ Name = 'Block Basic Auth'; AllowBasicAuthSmtp = $false; AllowBasicAuthPop = $false; AllowBasicAuthImap = $false })
Write-Demo 'exo-02-accepted-domains' @(@{ DomainName = $domain; DomainType = 'Authoritative'; Default = $true; AuthenticationType = 'Managed'; InitialDomain = $false }, @{ DomainName = $initial; DomainType = 'Authoritative'; Default = $false; AuthenticationType = 'Managed'; InitialDomain = $true })
Write-Demo 'exo-02-dkim' @(@{ Domain = $domain; Enabled = $true; Status = 'Valid'; Selector1CNAME = "selector1-fernquill-example._domainkey.$initial"; Selector2CNAME = "selector2-fernquill-example._domainkey.$initial"; LastChecked = Get-DemoDate 1; RotateOnDate = Get-DemoDate 120 }, @{ Domain = $initial; Enabled = $true; Status = 'Valid'; Selector1CNAME = ''; Selector2CNAME = ''; LastChecked = Get-DemoDate 1; RotateOnDate = Get-DemoDate 400 })
Write-Demo 'exo-03-inbound-connectors' @()
Write-Demo 'exo-03-outbound-connectors' @()
Write-Demo 'exo-03-transport-rules' @(@{ Name = 'Disclaimer - outbound'; State = 'Enabled'; Mode = 'Enforce'; Priority = 0; SetSCL = $null; SetHeaderName = $null; SetHeaderValue = $null; FromScope = 'InOrganization'; SentToScope = 'NotInOrganization'; HeaderContainsMessageHeader = $null; SenderDomainIs = @(); SenderIpRanges = @(); RedirectMessageTo = @(); BlindCopyTo = @() })
$base = @{ IsDefault = $true; Identity = 'Default'; RecommendedPolicyType = 'Custom' }
Write-Demo 'exo-04-antiphish' @($base + @{ ExcludedSenders = @(); ExcludedDomains = @(); Name = 'Office365 AntiPhish Default'; Enabled = $true; PhishThresholdLevel = 2; EnableTargetedUserProtection = $true; TargetedUsersToProtect = @("Avery Holloway;avery.holloway@$domain", "Morgan Fairbanks;morgan.fairbanks@$domain"); EnableOrganizationDomainsProtection = $true; EnableTargetedDomainsProtection = $true; TargetedDomainsToProtect = @('harrowgate-steel.example', 'tarnside-survey.example'); EnableMailboxIntelligence = $true; EnableMailboxIntelligenceProtection = $true; MailboxIntelligenceProtectionAction = 'MoveToJmf'; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine'; EnableFirstContactSafetyTips = $true; EnableSimilarUsersSafetyTips = $true; EnableSimilarDomainsSafetyTips = $true; EnableUnusualCharactersSafetyTips = $true; EnableSpoofIntelligence = $true; EnableViaTag = $true; EnableUnauthenticatedSender = $true; HonorDmarcPolicy = $true; DmarcRejectAction = 'Reject'; DmarcQuarantineAction = 'Quarantine'; AuthenticationFailAction = 'MoveToJmf'; ImpersonationProtectionState = 'Automatic' })
Write-Demo 'exo-04-eop-connection-filter' @($base + @{ IPAllowList = @(); IPBlockList = @(); EnableSafeList = $false })
# The advanced spam filter options, all off as Microsoft ships them.
$asfOff = @{}; foreach ($k in 'IncreaseScoreWithImageLinks', 'IncreaseScoreWithNumericIps', 'IncreaseScoreWithRedirectToOtherPort', 'IncreaseScoreWithBizOrInfoUrls', 'MarkAsSpamEmptyMessages', 'MarkAsSpamJavaScriptInHtml', 'MarkAsSpamFramesInHtml', 'MarkAsSpamObjectTagsInHtml', 'MarkAsSpamEmbedTagsInHtml', 'MarkAsSpamFormTagsInHtml', 'MarkAsSpamWebBugsInHtml', 'MarkAsSpamSensitiveWordList', 'MarkAsSpamFromAddressAuthFail', 'MarkAsSpamNdrBackscatter', 'MarkAsSpamSpfRecordHardFail') { $asfOff[$k] = 'Off' }
Write-Demo 'exo-04-eop-content-filter' @($base + $asfOff + @{ Name = 'Default'; BulkThreshold = 7; SpamAction = 'MoveToJmf'; HighConfidenceSpamAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; HighConfidencePhishAction = 'Quarantine'; BulkSpamAction = 'MoveToJmf'; ZapEnabled = $true; SpamZapEnabled = $true; PhishZapEnabled = $true; AllowedSenders = @(); AllowedSenderDomains = @(); BlockedSenders = @(); BlockedSenderDomains = @(); QuarantineRetentionPeriod = 30; InlineSafetyTipsEnabled = $true; MarkAsSpamBulkMail = 'On'; SpamQuarantineTag = 'DefaultFullAccessPolicy'; HighConfidenceSpamQuarantineTag = 'DefaultFullAccessWithNotificationPolicy'; PhishQuarantineTag = 'DefaultFullAccessWithNotificationPolicy'; HighConfidencePhishQuarantineTag = 'AdminOnlyAccessPolicy'; BulkQuarantineTag = 'DefaultFullAccessPolicy' })
Write-Demo 'exo-04-eop-malware' @($base + @{ EnableFileFilter = $true; FileTypeAction = 'Reject'; ZapEnabled = $true; EnableInternalSenderNotifications = $false; EnableInternalSenderAdminNotifications = $true; InternalSenderAdminAddress = "security@$domain"; QuarantineTag = 'AdminOnlyAccessPolicy' })
Write-Demo 'exo-04-outbound-spam' @($base + @{ Enabled = $true; AutoForwardingMode = 'Off'; RecipientLimitExternalPerHour = '500'; RecipientLimitInternalPerHour = '1000'; RecipientLimitPerDay = '1000'; ActionWhenThresholdReached = 'BlockUser'; NotifyOutboundSpam = $true; NotifyOutboundSpamRecipients = @("security@$domain"); BccSuspiciousOutboundMail = $false })
# No custom anti-phishing policy, so no rule: the default policy protects the partner domains (EM-048).
Write-Demo 'exo-04-antiphish-rules' @()
# No custom outbound spam policy, so no rule (EM-008).
Write-Demo 'exo-04-outbound-spam-rules' @()
Write-Demo 'exo-04-preset-rules-eop' @(@{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; Priority = 1; SentTo = @(); SentToMemberOf = @(); RecipientDomainIs = @($domain); ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() })
Write-Demo 'exo-04-preset-rules-mdo' @(@{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; Priority = 1; SentTo = @(); SentToMemberOf = @(); RecipientDomainIs = @($domain); ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() })
# The built-in protection preset's one rule, with nobody left out (EM-045).
Write-Demo 'exo-04-builtin-protection-rule' @(@{ Identity = 'ATP Built-In Protection Rule'; State = 'Enabled'; ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() })
Write-Demo 'exo-05-mdo-global' @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $true; AllowSafeDocsOpen = $false }
Write-Demo 'exo-05-mdo-safeattachments' @(@{ Name = 'Standard Preset Security Policy'; Enable = $true; Action = 'Block'; Redirect = $false; IsBuiltInProtection = $false; IsDefault = $false; QuarantineTag = 'AdminOnlyAccessPolicy' }, @{ Name = 'Built-In Protection Policy'; Enable = $true; Action = 'Block'; Redirect = $false; IsBuiltInProtection = $true; IsDefault = $false; QuarantineTag = 'AdminOnlyAccessPolicy' })
# The one Teams protection policy, with purging after delivery on (EM-049).
Write-Demo 'exo-05-teams-protection' @(@{ Name = 'Teams Protection Policy'; ZapEnabled = $true })
Write-Demo 'exo-05-mdo-safelinks' @(@{ Name = 'Standard Preset Security Policy'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true; TrackClicks = $true; AllowClickThrough = $false; ScanUrls = $true; EnableForInternalSenders = $true; DeliverMessageAfterScan = $true; DisableUrlRewrite = $false; IsBuiltInProtection = $false }, @{ Name = 'Built-In Protection Policy'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true; TrackClicks = $true; AllowClickThrough = $true; ScanUrls = $true; EnableForInternalSenders = $false; DeliverMessageAfterScan = $true; DisableUrlRewrite = $false; IsBuiltInProtection = $true })
Write-Demo 'exo-05-quarantine-policies' @(@{ Name = 'AdminOnlyAccessPolicy'; EndUserQuarantinePermissions = 'None'; ESNEnabled = $false; QuarantinePolicyType = 'QuarantinePolicy' }, @{ Name = 'DefaultFullAccessPolicy'; EndUserQuarantinePermissions = 'Full'; ESNEnabled = $false; QuarantinePolicyType = 'QuarantinePolicy' }, @{ Name = 'DefaultFullAccessWithNotificationPolicy'; EndUserQuarantinePermissions = 'Full'; ESNEnabled = $true; QuarantinePolicyType = 'QuarantinePolicy' })
Write-Demo 'exo-06-remote-domains' @(@{ DomainName = '*'; AutoForwardEnabled = $false; AllowedOOFType = 'External' })
Write-Demo 'exo-06-sharing-policies' @(@{ Name = 'Default Sharing Policy'; Enabled = $true; Default = $true; Domains = @('Anonymous:CalendarSharingFreeBusySimple', '*:CalendarSharingFreeBusySimple') })
Write-Demo 'exo-06-owa-policies' @(@{ Name = 'OwaMailboxPolicy-Default'; AdditionalStorageProvidersAvailable = $false; ThirdPartyFileProvidersEnabled = $false })
$mailboxes = @($members | Where-Object { $_.LicenseCount -gt 0 } | ForEach-Object { [ordered]@{ UserPrincipalName = $_.UserPrincipalName; DisplayName = $_.DisplayName; PrimarySmtpAddress = $_.UserPrincipalName; RecipientTypeDetails = 'UserMailbox'; LitigationHoldEnabled = $false; InPlaceHoldCount = 1; ArchiveStatus = 'Active'; ForwardingSmtpAddress = ''; ForwardingAddress = ''; DeliverToMailboxAndForward = $false; AuditEnabled = $true; WhenMailboxCreated = $_.CreatedDateTime; ExternalDirectoryObjectId = $_.Id } })
$mailboxes += @(@('Reception', 'reception'), @('Accounts Payable', 'ap'), @('Plotter Room', 'plotter-room'), @('Board Room', 'boardroom')) | ForEach-Object { [ordered]@{ UserPrincipalName = "$($_[1])@$domain"; DisplayName = $_[0]; PrimarySmtpAddress = "$($_[1])@$domain"; RecipientTypeDetails = $(if ($_[1] -match 'room') { 'RoomMailbox' } else { 'SharedMailbox' }); LitigationHoldEnabled = $false; InPlaceHoldCount = 1; ArchiveStatus = 'None'; ForwardingSmtpAddress = $(if ($_[1] -eq 'ap') { 'smtp:invoices@ledgerbox.example' } else { '' }); ForwardingAddress = ''; DeliverToMailboxAndForward = $($_[1] -eq 'ap'); AuditEnabled = $true; WhenMailboxCreated = Get-DemoDate 1000; ExternalDirectoryObjectId = (Get-DemoId 'ab000000' $_[1].Length) } }
Write-Demo 'exo-09-mailboxes' $mailboxes
Write-Demo 'exo-09-mailboxes-with-forwarding' @($mailboxes | Where-Object { $_.ForwardingSmtpAddress })
# Every mailbox sends from the company domain: none has its primary address on onmicrosoft.com (EM-044).
Write-Demo 'exo-09-mailboxes-summary' @{ Mailboxes = $mailboxes.Count; OnMicrosoftPrimary = 0; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @() }
Write-Demo 'exo-09-mailboxes-by-type' @($mailboxes | Group-Object { $_.RecipientTypeDetails } | ForEach-Object { @{ Name = $_.Name; Count = $_.Count } })
Write-Demo 'exo-10-cas-mailboxes' @($mailboxes | ForEach-Object { [ordered]@{ PrimarySmtpAddress = $_.UserPrincipalName; ActiveSyncEnabled = $true; ImapEnabled = $false; PopEnabled = $false; SmtpClientAuthenticationDisabled = $null; OWAEnabled = $true; MAPIEnabled = $true; EwsEnabled = $true } })
Write-Demo 'exo-10-cas-summary' @{ Total = $mailboxes.Count; ImapEnabled = 0; PopEnabled = 0; ActiveSyncEnabled = $mailboxes.Count; SmtpAuthExplicitlyEnabled = 0 }
Write-Demo 'exo-11-attack-simulations' @(@{ DisplayName = 'Q3 credential harvest'; Status = 'succeeded'; LaunchDateTime = Get-DemoDate 70; CompletionDateTime = Get-DemoDate 56; AttackTechnique = 'credentialHarvesting'; Report = @{ Simulated = 371; Compromised = 14; Reported = 122 } })
# Exchange PowerShell left on for everyone: the admins, and the rest of the staff the check counts.
# Counted as the collector counts it: everyone with the setting on, then the people among them who hold no role, of whom the first 500 are listed.
$psPeople = @($mailboxes | Where-Object { $_.RecipientTypeDetails -notmatch '^(SharedMailbox|RoomMailbox|EquipmentMailbox|SchedulingMailbox)$' -and $_.UserPrincipalName -notin $holderUpns })
Write-Demo 'exo-12-remote-powershell-users' @($psPeople | Select-Object -First 500 | ForEach-Object { @{ UserPrincipalName = $_.UserPrincipalName; RecipientTypeDetails = $_.RecipientTypeDetails } })
Write-Demo 'exo-12-remote-powershell-summary' @{ RemotePowerShellEnabled = $mailboxes.Count; NonAdmin = $psPeople.Count; Listed = [Math]::Min(500, $psPeople.Count); AdminsExcluded = $true }
Write-Demo 'exo-13-external-in-outlook' @(@{ Enabled = $true; AllowList = @() })
Write-Demo 'exo-13-report-submission' @(@{ ReportChatMessageEnabled = $true; ReportChatMessageToCustomizedAddressEnabled = $true; EnableReportToMicrosoft = $true; ReportJunkToCustomizedAddress = $true; ReportPhishToCustomizedAddress = $true })
# The allow entries of the Tenant Allow/Block List, one with an end date and one with a note (EM-046), and the rights
# management switches (PV-021).
Write-Demo 'exo-14-allow-block-list' @(
    @{ ListType = 'Sender'; Value = 'surveying-partner.example'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = Get-DemoDate -20; HasNotes = $true; LastModifiedDateTime = Get-DemoDate 10 }
    @{ ListType = 'Url'; Value = 'plans.surveying-partner.example'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = $null; HasNotes = $true; LastModifiedDateTime = Get-DemoDate 40 }
)
Write-Demo 'exo-15-irm-configuration' @{ AzureRMSLicensingEnabled = $true; InternalLicensingEnabled = $true }
Write-Demo 'exo-07-eas-org-settings' @{ DefaultAccessLevel = 'Allow' }
Write-Demo 'exo-07-mobile-device-policies' @()
Write-Demo 'exo-08-role-groups' @(@{ Name = 'Organization Management'; Members = @('Avery Holloway', 'Jordan Lindqvist') })
# The roles that let people install Outlook add-ins are off the default policy (EM-047).
Write-Demo 'exo-08-role-assignment-policies' @(@{ Name = 'Default Role Assignment Policy'; IsDefault = $true; Roles = @('MyBaseOptions', 'MyContactInformation', 'MyDistributionGroupMembership', 'MyProfileInformation', 'MyTextMessaging', 'MyVoiceMail') })
# Timesheet Export reads the calendars of the project managers alone, by RBAC for Applications, and holds no calendar
# permission in Entra that would reach every mailbox (EM-050). Its service principal is the one the grants above name.
Write-Demo 'exo-08-app-role-assignments' @(
    [ordered]@{ Name = 'Timesheet Export calendars'; Role = 'Application Calendars.Read'; App = (& $spId (Get-DemoId 'f7000000' 2)); RoleAssigneeName = 'Timesheet Export'; RoleAssigneeType = 'ServicePrincipal'; Enabled = $true; CustomResourceScope = 'Project managers'; RecipientAdministrativeUnitScope = $null; RecipientGroupScope = $null; RecipientOrganizationalUnitScope = $null }
)
# No application access policy: Fernquill limits its apps by RBAC for Applications alone (EM-050).
Write-Demo 'exo-08-app-access-policies' @()

# --- SharePoint, OneDrive, Teams ---------------------------------------------------------------------------------------------------
$sites = [System.Collections.Generic.List[object]]::new()
$site = { param([string] $Url, [string] $Title, [string] $Template, [string] $Sharing, [string] $Label, [bool] $Ownerless = $false, [bool] $OneDrive = $false) [ordered]@{ Url = $Url; Title = $Title; Template = $Template; SharingCapability = $Sharing; StorageUsageCurrent = 200 + $rnd.Next(90000); LastContentModifiedDate = Get-DemoDate ($rnd.NextDouble() * 60); Owner = ''; OwnerEmail = $(if ($Ownerless) { '' } else { "avery.holloway@$domain" }); OwnerLoginName = ''; OwnerName = $(if ($Ownerless) { '' } else { 'Avery Holloway' }); GroupId = $(if ($Template -like 'GROUP*') { Get-DemoId 'e5000000' ($sites.Count + 1) } else { '00000000-0000-0000-0000-000000000000' }); SensitivityLabel = $Label; LockState = 'Unlock'; RestrictedAccessControl = $false; RestrictContentOrgWideSearch = $false; DenyAddAndCustomizePages = 'Enabled'; IsOneDrive = $OneDrive; IsSystem = $false; Ownerless = $Ownerless } }
$labelGeneral = 'b7a3c0de-0000-4000-8000-000000000001'; $labelConfidential = 'b7a3c0de-0000-4000-8000-000000000003'
$spoBase = 'https://fernquilldemo.sharepoint.com/sites'
$sites.Add((& $site "$spoBase/intranet" 'Fernquill Intranet' 'SITEPAGEPUBLISHING#0' 'Disabled' $labelGeneral))
$n = 0; foreach ($p in $projects) { $n++; $sites.Add((& $site "$spoBase/project-$($p.ToLower().Replace(' ', '-'))" "Project - $p" 'GROUP#0' $(if ($n -in 3, 7) { 'ExternalUserAndGuestSharing' } else { 'ExistingExternalUserSharingOnly' }) $(if ($n -le 7) { $labelConfidential } else { '' }) ($n -ge 9))) }
foreach ($d in 'Engineering', 'Projects', 'Field Services', 'Finance', 'Operations', 'Sales', 'People', 'IT') { $sites.Add((& $site "$spoBase/$($d.ToLower().Replace(' ', '-'))" $d 'GROUP#0' 'Disabled' $(if ($d -in 'Finance', 'People') { $labelConfidential } else { $labelGeneral }))) }
foreach ($u in ($members | Select-Object -First 300)) { $sites.Add((& $site "https://fernquilldemo-my.sharepoint.com/personal/$($u.UserPrincipalName.Replace('@', '_').Replace('.', '_'))" $u.DisplayName 'SPSPERS#10' 'ExistingExternalUserSharingOnly' '' $false $true)) }
Write-Demo 'spo-sites' @($sites)
Write-Demo 'spo-sites-summary' @{ Total = $sites.Count; OneDrives = 300; Sites = $sites.Count - 300; AnonymousSharingAllowed = 2; Ownerless = 2; Labeled = @($sites | Where-Object { $_.SensitivityLabel -and -not $_.IsOneDrive }).Count; RestrictedAccessControl = 0; ByTemplate = @($sites | Group-Object Template | ForEach-Object { @{ Name = $_.Name; Count = $_.Count } }) }
Write-Demo 'spo-tenant-settings' @{
    SharingCapability = 'ExternalUserAndGuestSharing'; DefaultSharingLinkType = 'Internal'; DefaultLinkPermission = 'View'; RequireAnonymousLinksExpireInDays = 14; FileAnonymousLinkType = 'View'; FolderAnonymousLinkType = 'View'
    OneDriveSharingCapability = 'ExistingExternalUserSharingOnly'; SharingDomainRestrictionMode = 'None'; SharingAllowedDomainList = $null; SharingBlockedDomainList = $null; ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 90
    ShowEveryoneClaim = $false; ShowEveryoneExceptExternalUsersClaim = $false; ShowAllUsersClaim = $false; LegacyAuthProtocolsEnabled = $false; ConditionalAccessPolicy = 'AllowLimitedAccess'; EnableRestrictedAccessControl = $false
    EnableAzureADB2BIntegration = $true; EmailAttestationRequired = $true; EmailAttestationReAuthDays = 30; PreventExternalUsersFromResharing = $true; NotifyOwnersWhenItemsReshared = $true; RequireAcceptingAccountMatchInvitedAccount = $true; DisallowInfectedFileDownload = $true
    ShowPeoplePickerSuggestionsForGuestUsers = $false; EnableAIPIntegration = $true; BlockUserInfoVisibilityInOneDrive = 'ApplyToNoUsers'; OneDriveLoopSharingCapability = 'ExistingExternalUserSharingOnly'; CoreSharingCapability = 'ExternalUserAndGuestSharing'
    EnableSensitivityLabelforPDF = $true; DisableDocumentLibraryDefaultLabeling = $false
}
Write-Demo 'spo-tenant-settings-graph' @{ sharingCapability = 'externalUserAndGuestSharing'; sharingDomainRestrictionMode = 'none'; isLegacyAuthProtocolsEnabled = $false; isResharingByExternalUsersEnabled = $false; idleSessionSignOut = @{ isEnabled = $true; signOutAfterInSeconds = 28800; warnAfterInSeconds = 27900 }; sharingAllowedDomainList = @(); sharingBlockedDomainList = @(); isUnmanagedSyncAppForTenantRestricted = $true; isMacSyncAppEnabled = $true; isLoopEnabled = $true; isSiteCreationEnabled = $false; deletedUserPersonalSiteRetentionPeriodInDays = 365 }
Write-Demo 'spo-restricted-search' @{ Mode = 'Disabled'; AllowedSites = 0 }
Write-Demo 'spo-dag-site-permissions' @{ Sites = @($sites | Where-Object { -not $_.IsOneDrive } | Select-Object -First 8 | ForEach-Object { @{ Url = $_.Url; Title = $_.Title; EveryoneExceptExternalUsers = $(if ($_.Title -in 'Fernquill Intranet', 'Project - Harbor Terminal') { $true } else { $false }); ExternalUsers = $(if ($_.SharingCapability -eq 'ExternalUserAndGuestSharing') { 3 } else { 0 }); AnyoneLinks = $(if ($_.SharingCapability -eq 'ExternalUserAndGuestSharing') { 4 } else { 0 }) } }) }
Write-Demo 'teams-federation' @{ Identity = 'Global'; AllowFederatedUsers = $true; AllowPublicUsers = $false; AllowedDomains = 'AllowAllKnownDomains'; BlockedDomains = @(); AllowTeamsConsumer = $false; AllowTeamsConsumerInbound = $false; AllowTeamsSms = $false; ExternalAccessWithTrialTenants = 'Blocked'; TreatDiscoveredPartnersAsUnverified = $true; BlockAllSubdomains = $false }
Write-Demo 'teams-external-access' @(@{ Identity = 'Global'; EnableFederationAccess = $true; CommunicationWithExternalOrgs = 'OrganizationDefault'; EnableTeamsConsumerAccess = $false; EnableTeamsConsumerInbound = $false; EnablePublicCloudAudioVideoAccess = $true; EnableOutsideAccess = $true })
Write-Demo 'teams-client-config' @{ Identity = 'Global'; AllowEmailIntoChannel = $false; AllowDropBox = $false; AllowBox = $false; AllowGoogleDrive = $false; AllowShareFile = $false; AllowEgnyte = $false; AllowGuestUser = $true; AllowSkypeBusinessInterop = $false }
Write-Demo 'teams-meeting-policy-global' @{ Identity = 'Global'; AllowAnonymousUsersToJoinMeeting = $true; AllowAnonymousUsersToStartMeeting = $false; AllowAnonymousUsersToDialOut = $false; AutoAdmittedUsers = 'EveryoneInCompanyExcludingGuests'; AllowExternalParticipantGiveRequestControl = $false; AllowParticipantGiveRequestControl = $false; DesignatedPresenterRoleMode = 'EveryoneInCompanyUserOverride'; AllowCloudRecording = $true; AllowTranscription = $true; MeetingChatEnabledType = 'Enabled'; AllowExternalNonTrustedMeetingChat = $false; ExplicitRecordingConsent = 'Disabled'; AllowPSTNUsersToBypassLobby = $false }
Write-Demo 'teams-live-event-policy-global' @{ Identity = 'Global'; AllowBroadcastScheduling = $true; AllowBroadcastTranscription = $false; BroadcastAttendeeVisibilityMode = 'EveryoneInCompany'; BroadcastRecordingMode = 'UserOverride' }
# The older permission policy says what the org-wide app settings below say, kind by kind: third-party apps limited,
# custom apps open. The two are sources for the same answers (CL-014, CL-029), so they must not disagree.
Write-Demo 'teams-app-permission-policies' @{ Identity = 'Global'; DefaultCatalogAppsType = 'AllowedAppList'; GlobalCatalogAppsType = 'AllowedAppList'; PrivateCatalogAppsType = 'BlockedAppList'; DefaultCatalogApps = @(); GlobalCatalogApps = @(@{ Id = 'app-1' }, @{ Id = 'app-2' }); PrivateCatalogApps = @() }
# App centric management: third-party apps off by default, a handful opened one by one.
Write-Demo 'teams-app-settings' @(@{ SettingName = 'DefaultApp'; SettingValue = 'All'; Users = ''; Groups = '' }, @{ SettingName = 'GlobalApp'; SettingValue = 'None'; Users = ''; Groups = '' }, @{ SettingName = 'PrivateApp'; SettingValue = 'All'; Users = ''; Groups = '' }, @{ SettingName = 'EnableCopilotExtensibility'; SettingValue = 'Some'; Users = ''; Groups = 'Copilot Pilot' })
$teamsApps = @(@('Planner', 'Everyone', 'Unblocked'), @('Approvals', 'Everyone', 'Unblocked'), @('Lists', 'Everyone', 'Unblocked'), @('Viva Learning', 'Everyone', 'Unblocked'), @('Drawing Vault', 'Everyone', 'Unblocked'), @('Site Diary', 'UsersandGroups', 'Unblocked'), @('Survey Pro', 'UsersandGroups', 'Unblocked'), @('Arcade Break', 'Noone', 'Blocked'))
$n = 0
Write-Demo 'teams-app-availability' @($teamsApps | ForEach-Object { $n++; [ordered]@{ Id = Get-DemoId 'a7000000' $n; AppName = $_[0]; IsBlocked = $_[2]; AvailableTo = $_[1]; AvailableToChangedUtc = Get-DemoDate (20 + $n * 9); InstalledFor = 'Noone' } })
Write-Demo 'teams-guest-messaging' @{ Identity = 'Global'; AllowUserChat = $true; AllowUserEditMessage = $true; AllowUserDeleteMessage = $false; AllowGiphy = $true; GiphyRatingType = 'Strict' }
Write-Demo 'teams-messaging-policies' @(@{ Identity = 'Global'; AllowUrlPreviews = $true; AllowUserChat = $true; AllowGiphy = $true; GiphyRatingType = 'Moderate'; AllowSecurityEndUserReporting = $true; AllowCommunicationComplianceEndUserReporting = $true })

# --- Purview, governance ---------------------------------------------------------------------------------------------------------
Write-Demo 'pv-01-sensitivity-labels' @(
    @{ Name = 'Public'; DisplayName = 'Public'; Guid = 'b7a3c0de-0000-4000-8000-000000000000'; Priority = 0; Disabled = $false; ContentType = 'File, Email'; EncryptionEnabled = $false; ParentId = $null; SiteAndGroupProtectionEnabled = $false }
    @{ Name = 'General'; DisplayName = 'General'; Guid = $labelGeneral; Priority = 1; Disabled = $false; ContentType = 'File, Email, Site, UnifiedGroup'; EncryptionEnabled = $false; ParentId = $null; SiteAndGroupProtectionEnabled = $true }
    @{ Name = 'Confidential'; DisplayName = 'Confidential'; Guid = 'b7a3c0de-0000-4000-8000-000000000002'; Priority = 2; Disabled = $false; ContentType = 'File, Email'; EncryptionEnabled = $false; ParentId = $null; SiteAndGroupProtectionEnabled = $false }
    @{ Name = 'Confidential-Project'; DisplayName = 'Confidential \ Project team'; Guid = $labelConfidential; Priority = 3; Disabled = $false; ContentType = 'File, Email, Site, UnifiedGroup'; EncryptionEnabled = $true; ParentId = 'b7a3c0de-0000-4000-8000-000000000002'; SiteAndGroupProtectionEnabled = $true }
    @{ Name = 'Highly-Confidential'; DisplayName = 'Highly Confidential'; Guid = 'b7a3c0de-0000-4000-8000-000000000004'; Priority = 4; Disabled = $false; ContentType = 'File, Email'; EncryptionEnabled = $true; ParentId = $null; SiteAndGroupProtectionEnabled = $false }
)
Write-Demo 'pv-01-label-policies' @(@{ Name = 'Fernquill labels - everyone'; Enabled = $true; Mode = 'Enforce'; Labels = @('Public', 'General', 'Confidential', 'Confidential-Project', 'Highly-Confidential'); ExchangeLocation = @('All'); ModernGroupLocation = @(); Settings = @('[mandatory, true]', '[defaultlabelid, b7a3c0de-0000-4000-8000-000000000001]', '[requiredowngradejustification, true]') })
Write-Demo 'pv-01-autolabel-policies' @()
Write-Demo 'pv-02-dlp-policies' @(
    @{ Name = 'U.S. Financial Data'; Enabled = $true; Mode = 'Enable'; Priority = 0; Workload = 'Exchange, SharePoint, OneDriveForBusiness'; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsLocation = @(); EndpointDlpLocation = @(); EnforcementPlanes = @(); WhenCreated = Get-DemoDate 400; WhenChanged = Get-DemoDate 90 }
    @{ Name = 'Project drawings leaving the company'; Enabled = $true; Mode = 'TestWithNotifications'; Priority = 1; Workload = 'Exchange, SharePoint, OneDriveForBusiness, EndpointDevices'; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsLocation = @(); EndpointDlpLocation = @('All'); EnforcementPlanes = @(); WhenCreated = Get-DemoDate 60; WhenChanged = Get-DemoDate 12 }
)
# The sensitive information types each rule looks for, as the collector saves them: Microsoft's built-in name and id
# (the three PV-014 judges as ScubaGear's tests carry them; verify the ids of the other two).
# The financial policy was widened from Microsoft's template to the tax and Social Security numbers.
$sit = { param([string] $Name, [string] $Id) [ordered]@{ Name = $Name; Id = $Id } }
$financialTypes = @(
    (& $sit 'Credit Card Number' '50842eb7-edc8-4019-85dd-5a5c1f2bb085'), (& $sit 'U.S. Bank Account Number' 'a2ce32a8-f935-4bb6-8e96-2a5157672e2c')
    (& $sit 'ABA Routing Number' 'cb353f78-2b72-4c3c-8827-92ebe4f69fdf'), (& $sit 'U.S. Individual Taxpayer Identification Number (ITIN)' 'e55e2a32-f92d-4985-a35d-a0b269eb687b')
    (& $sit 'U.S. Social Security Number (SSN)' 'a44669fe-0d48-453d-a9b1-2cc83f2cba77')
)
Write-Demo 'pv-02-dlp-rules' @(
    @{ Name = 'High volume of financial data'; ParentPolicyName = 'U.S. Financial Data'; Disabled = $false; Priority = 0; ReportSeverityLevel = 'High'; BlockAccess = $true; BlockAccessScope = 'PerUser'; NotifyUser = @('LastModifier', 'Owner'); Mode = 'Enable'; IsAdvancedRule = $false; UsesInsiderRiskLevel = $false; SensitiveInformationTypes = $financialTypes }
    @{ Name = 'Low volume of financial data'; ParentPolicyName = 'U.S. Financial Data'; Disabled = $false; Priority = 1; ReportSeverityLevel = 'Low'; BlockAccess = $false; BlockAccessScope = $null; NotifyUser = @('LastModifier'); Mode = 'Enable'; IsAdvancedRule = $false; UsesInsiderRiskLevel = $false; SensitiveInformationTypes = $financialTypes }
    @{ Name = 'Drawings shared outside'; ParentPolicyName = 'Project drawings leaving the company'; Disabled = $false; Priority = 0; ReportSeverityLevel = 'Medium'; BlockAccess = $false; BlockAccessScope = $null; NotifyUser = @('LastModifier'); Mode = 'TestWithNotifications'; IsAdvancedRule = $false; UsesInsiderRiskLevel = $false; SensitiveInformationTypes = @((& $sit 'Fernquill drawing number' (Get-DemoId 'd1a90000' 1))) }
)
Write-Demo 'pv-07-alert-policies' @(
    'Suspicious email sending patterns detected', 'Suspicious connector activity', 'Suspicious email forwarding activity', 'Messages have been delayed',
    'Tenant restricted from sending unprovisioned email', 'Tenant restricted from sending email', 'Elevation of Exchange admin privilege' | ForEach-Object {
        @{ Name = $_; Disabled = $false; Severity = 'High'; Category = 'ThreatManagement'; ThreatType = 'Activity'; IsSystemRule = $true; NotifyUser = @('TenantAdmins'); NotificationEnabled = $true }
    }
)
Write-Demo 'pv-03-retention-policies' @(
    @{ Name = 'Mail - 7 years'; Enabled = $true; Mode = 'Enforce'; Workload = 'Exchange'; DistributionStatus = 'Success'; RestrictiveRetention = $false; ExchangeLocation = @('All'); SharePointLocation = @(); OneDriveLocation = @(); TeamsChatLocation = @(); TeamsChannelLocation = @(); ModernGroupLocation = @(); WhenChanged = Get-DemoDate 300 }
    @{ Name = 'Project sites - 10 years'; Enabled = $true; Mode = 'Enforce'; Workload = 'SharePoint, OneDriveForBusiness'; DistributionStatus = 'Success'; RestrictiveRetention = $false; ExchangeLocation = @(); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsChatLocation = @(); TeamsChannelLocation = @(); ModernGroupLocation = @(); WhenChanged = Get-DemoDate 300 }
)
Write-Demo 'pv-04-insider-risk-policies' @()
Write-Demo 'pv-04-communication-compliance' @()
Write-Demo 'pv-04-communication-compliance-rules' @()
Write-Demo 'pv-05-audit-retention-policies' @(@{ Name = 'Sign-ins and admin actions - 1 year'; RetentionDuration = 'OneYear'; Priority = 1; RecordTypes = @('AzureActiveDirectory', 'ExchangeAdmin') })
Write-Demo 'pv-08-role-groups' @(@{ Name = 'ComplianceAdministrator'; Members = @('Riley Okonkwo'); Roles = @('Case Management', 'Compliance Administrator') }, @{ Name = 'eDiscoveryManager'; Members = @('Morgan Fairbanks'); Roles = @('Case Management', 'Review') })
Write-Demo 'gov-01-access-reviews' @(
    @{ DisplayName = 'Quarterly - guests in project teams'; Status = 'InProgress'; Recurring = $true; ScopeQuery = "/groups?`$filter=(groupTypes/any(c:c+eq+'Unified'))/members/microsoft.graph.user/?`$filter=(userType eq 'Guest')"; AutoApply = $true }
    @{ DisplayName = 'Quarterly - privileged roles'; Status = 'NotStarted'; Recurring = $true; ScopeQuery = '/roleManagement/directory/roleAssignmentScheduleInstances'; AutoApply = $true }
)
Write-Demo 'gov-02-access-packages-summary' @{ Packages = 2; Catalogs = 1; ConnectedOrganizations = 1 }
# One package for a partner, whose access runs out and who waits for approval, and one for staff, which is reviewed.
Write-Demo 'gov-02-assignment-policies' @(
    [ordered]@{ Id = (Get-DemoId 'e9000000' 1); DisplayName = 'Partner engineers'; AccessPackageId = (Get-DemoId 'e8000000' 1); AccessPackageName = 'Joint project workspace'; AllowedTargetScope = 'specificConnectedOrganizationUsers'; RequestsAllowed = $true; ExpirationType = 'afterDuration'; ReviewEnabled = $false; ReviewRecurrence = $null; AddRequestsAllowed = $true; AddApprovalRequired = $true; Automatic = $false }
    [ordered]@{ Id = (Get-DemoId 'e9000000' 2); DisplayName = 'All staff'; AccessPackageId = (Get-DemoId 'e8000000' 2); AccessPackageName = 'Survey tools'; AllowedTargetScope = 'allMemberUsers'; RequestsAllowed = $true; ExpirationType = 'noExpiration'; ReviewEnabled = $true; ReviewRecurrence = 'absoluteMonthly'; AddRequestsAllowed = $true; AddApprovalRequired = $false; Automatic = $false }
)
# Whether those policies' approvers are there (GV-016), and what the catalog holds and the packages hand out (GV-015, GV-017).
Write-Demo 'gov-02-package-approvers' @(
    [ordered]@{ PolicyId = (Get-DemoId 'e9000000' 1); PolicyName = 'Partner engineers'; AccessPackageName = 'Joint project workspace'; ApprovalRequired = $true; Stages = 1; StagesWithoutApprover = 0; PeopleAndGroups = 2; WithoutId = 0; PeopleGone = 0; PeopleOff = 0; GroupsGone = 0; GroupsEmpty = 0; NotRead = 0 }
    [ordered]@{ PolicyId = (Get-DemoId 'e9000000' 2); PolicyName = 'All staff'; AccessPackageName = 'Survey tools'; ApprovalRequired = $false; Stages = 0; StagesWithoutApprover = 0; PeopleAndGroups = 0; WithoutId = 0; PeopleGone = 0; PeopleOff = 0; GroupsGone = 0; GroupsEmpty = 0; NotRead = 0 }
)
$packageGroup = { [ordered]@{ OriginSystem = 'AadGroup'; OriginId = (Get-DemoId 'e5000000' 1); GroupExists = $true } }
$packageApp = { [ordered]@{ OriginSystem = 'AadApplication'; OriginId = (Get-DemoId 'f7000000' 2) } }
$named = { param([string] $Name, $Row) $r = [ordered]@{ DisplayName = $Name }; foreach ($k in $Row.get_Keys()) { $r[$k] = $Row[$k] }; $r }
Write-Demo 'gov-02-catalog-resources' ([ordered]@{
        SharePointSitesListed = $true
        Packages              = @(
            [ordered]@{ Id = (Get-DemoId 'e8000000' 1); Name = 'Joint project workspace'; CatalogId = (Get-DemoId 'e7000000' 1); Read = $true; Resources = @((& $packageGroup)) }
            [ordered]@{ Id = (Get-DemoId 'e8000000' 2); Name = 'Survey tools'; CatalogId = (Get-DemoId 'e7000000' 1); Read = $true; Resources = @((& $packageApp)) }
        )
        Catalogs              = @([ordered]@{ Id = (Get-DemoId 'e7000000' 1); Name = 'General'; Read = $true; Resources = @((& $named 'Project workspace' (& $packageGroup)), (& $named 'Survey tools' (& $packageApp))) })
    })
Write-Demo 'gov-03-lifecycle-workflows' @(@{ DisplayName = 'Joiner - first day'; Category = 'joiner'; IsEnabled = $true }, @{ DisplayName = 'Leaver - last day'; Category = 'leaver'; IsEnabled = $true })
$pimGroupRows = @($groupPeople | Where-Object { $_.Membership -eq 'EligibleMember' } | ForEach-Object { [ordered]@{ Id = "pg-$($_.Who.Id)"; GroupId = '22222222-2222-2222-2222-222222222202'; AccessId = 'member'; PrincipalId = $_.Who.Id; Status = 'Provisioned'; MemberType = 'Direct' } })
Write-Demo 'gov-04-pim-groups' $pimGroupRows
Write-Demo 'gov-04-pim-groups-summary' @{ EligibleAssignments = $pimGroupRows.Count; Groups = 1; RoleAssignableGroups = 2; GroupsRead = 2 }
Write-Demo 'gov-05-administrative-units' @()
Write-Demo 'az-11-m365-backup' @{ ServiceStatus = 'enabled'; SharePointPolicies = 1; OneDrivePolicies = 1; ExchangePolicies = 1 }

# --- The run's own files -------------------------------------------------------------------------------------------------------------
# Power BI and Power Platform: a tenant that approved the optional reads. Mostly sound, with the gaps most tenants have:
# guests open shared Power BI content everywhere, trial environments are open to anyone, only the default environment
# has a DLP policy, and tenant isolation is off.
$setting = { param([string] $Name, [string] $Title, [string] $Group, [bool] $Enabled, [string[]] $Groups = @()) @{ SettingName = $Name; Title = $Title; Group = $Group; Enabled = $Enabled; CanSpecifySecurityGroups = $true; EnabledSecurityGroups = @($Groups); ExcludedSecurityGroups = @() } }
Write-Demo 'pbi-01-tenant-settings' @(
    (& $setting 'PublishToWeb' 'Publish to web' 'Export and sharing settings' $false)
    (& $setting 'AllowGuestUserToAccessSharedContent' 'Guest users can access Microsoft Fabric' 'Export and sharing settings' $true)
    (& $setting 'ExternalSharingV2' 'Users can invite guest users to collaborate through item sharing and permissions' 'Export and sharing settings' $true @('SG-PowerBI-ExternalSharing'))
    (& $setting 'ServicePrincipalAccessPermissionAPIs' 'Service principals can call Fabric public APIs' 'Developer settings' $false)
    (& $setting 'AllowServicePrincipalsCreateAndUseProfiles' 'Allow service principals to create and use profiles' 'Developer settings' $false)
    (& $setting 'BlockResourceKeyAuthentication' 'Block ResourceKey Authentication' 'Developer settings' $false)
    (& $setting 'RScriptVisual' 'Interact with and share R and Python visuals' 'R and Python visuals settings' $true)
    (& $setting 'EimInformationProtectionEdit' 'Allow users to apply sensitivity labels for content' 'Information protection' $true)
    (& $setting 'ExportToExcelSetting' 'Export to Excel' 'Export and sharing settings' $true)
)
Write-Demo 'pp-01-tenant-settings' @{
    walkMeOptOut = $false; disableNPSCommentsReachout = $false; disableNewsletterSendout = $false; disableEnvironmentCreationByNonAdminUsers = $true; disablePortalsCreationByNonAdminUsers = $true
    disableSurveyFeedback = $false; disableTrialEnvironmentCreationByNonAdminUsers = $false; disableCapacityAllocationByEnvironmentAdmins = $false; disableSupportTicketsVisibleByAllUsers = $false
    powerPlatform = @{ powerApps = @{ disableShareWithEveryone = $true; enableGuestsToMake = $false }; search = @{ disableDocsSearch = $false } }
}
$defaultEnvironment = "Default-$tenantId"
Write-Demo 'pp-02-environments' @(
    @{ Name = $defaultEnvironment; DisplayName = 'Fernquill Engineering (default)'; IsDefault = $true; Sku = 'Default'; Location = 'unitedstates'; CreatedTime = Get-DemoDate 900 }
    @{ Name = '5c1a0f6e-7d2b-4c3a-9e41-2b7f0a6d1c01'; DisplayName = 'Field apps'; IsDefault = $false; Sku = 'Production'; Location = 'unitedstates'; CreatedTime = Get-DemoDate 420 }
    @{ Name = '5c1a0f6e-7d2b-4c3a-9e41-2b7f0a6d1c02'; DisplayName = 'Sandbox - finance'; IsDefault = $false; Sku = 'Sandbox'; Location = 'unitedstates'; CreatedTime = Get-DemoDate 75 }
)
Write-Demo 'pp-03-dlp-policies' @(@{ Name = 'd0b6a1e2-3f44-4a55-8c66-7d8e9f0a1b2c'; DisplayName = 'Default environment guardrail'; EnvironmentType = 'OnlyEnvironments'; Environments = @($defaultEnvironment) })
Write-Demo 'pp-04-tenant-isolation' @{ IsDisabled = $true; AllowedTenants = 0 }

# --- Active Directory (-Hybrid) --------------------------------------------------------------------------------------
# The files Get-ADBaseline.ps1 writes, with its names and columns, as Import-PostureEvidence copies them into the run.
# One domain in its own forest, two domain controllers, Entra Connect syncing the workforce. Looked after, mostly:
# the gaps are a backup service account in Backup Operators without the admin protections, an old SQL service
# account that can be Kerberoasted, two accounts whose passwords never expire, and passwords that expire on a schedule.
$adWritten = [System.Collections.Generic.List[string]]::new()
if ($Hybrid) {
    $adDomain = "corp.$domain"
    $adDn = 'DC=corp,DC=fernquill,DC=example'
    $adRnd = [System.Random]::new(20261117)
    function Write-DemoAd([string] $Name, $Data) {
        [System.IO.File]::WriteAllText((Join-Path $ev "$Name.json"), (ConvertTo-Json -InputObject $Data -Depth 20), $utf8)
        $adWritten.Add("$Name.json")
    }
    $adCollected = $AsOf.AddHours(-20)
    $adAgo = { param([double] $Days) $adCollected.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }

    Write-DemoAd 'ad-01-forest-domain' ([ordered]@{
            ForestName = $adDomain; ForestFunctionalLevel = 'Windows2016Forest'; DomainName = $adDomain; DomainFunctionalLevel = 'Windows2016Domain'
            DomainCount = 1; Sites = 2; GlobalCatalogs = 2; ForestDomains = @($adDomain); DomainsCollected = @($adDomain); UpnSuffixes = @($adDomain, $domain)
            Fsmo = [ordered]@{ SchemaMaster = "DC01.$adDomain"; DomainNamingMaster = "DC01.$adDomain"; PdcEmulator = "DC01.$adDomain"; RidMaster = "DC01.$adDomain"; InfrastructureMaster = "DC02.$adDomain" }
            RecycleBinEnabled = $true; MachineAccountQuota = 0
            PasswordPolicy = [ordered]@{ MinPasswordLength = 14; ComplexityEnabled = $true; LockoutThreshold = 10; LockoutDurationMinutes = 15; MaxPasswordAgeDays = 180; PasswordHistoryCount = 24; ReversibleEncryptionEnabled = $false }
            FineGrainedPolicies = @([ordered]@{ Name = 'Service accounts'; MinPasswordLength = 25; AppliesTo = 1; Precedence = 10 })
            CollectedUtc = $adCollected.ToString('o'); StaleDays = 90
        })
    # The survey firm Fernquill bought keeps its own forest for now, behind an external trust with SID filtering on.
    Write-DemoAd 'ad-01-trusts' @([ordered]@{ Name = 'meridian-survey.example'; Direction = 'Outbound'; TrustType = 'Uplevel'; TrustAttributes = 4; SidFilteringQuarantined = $true; SidFilteringForestAware = $false; SelectiveAuthentication = $true; IntraForest = $false; TgtDelegation = $false })
    $dcRow = { param([string] $Name, [string] $Site, [string] $Ip) [ordered]@{ Name = $Name; OperatingSystem = 'Windows Server 2022 Standard'; OperatingSystemVersion = '10.0 (20348)'; Site = $Site; IsGlobalCatalog = $true; IsReadOnly = $false; IPv4Address = $Ip; Supported = $true } }
    Write-DemoAd 'ad-02-domain-controllers' @((& $dcRow 'DC01' 'Head-Office' '10.20.0.10'), (& $dcRow 'DC02' 'Field-Yard' '10.40.0.10'))

    # Both domain controllers as Windows sets them: no SMB 1, signing on and required.
    Write-DemoAd 'ad-02-dc-smb' @(foreach ($n in 'DC01', 'DC02') { [ordered]@{ Name = $n; Read = $true; EnableSMB1Protocol = $false; EnableSecuritySignature = $true; RequireSecuritySignature = $true } })

    $adUser = { param([string] $Sam, [string] $Name, [string] $Ou = 'OU=Admins,OU=Fernquill') [ordered]@{ Sam = $Sam; Name = $Name; Dn = "CN=$Name,$Ou,$adDn" } }
    $administrator = [ordered]@{ Sam = 'Administrator'; Name = 'Administrator'; Dn = "CN=Administrator,CN=Users,$adDn" }
    $admAvery = & $adUser 'adm-avery' 'Avery Holloway (admin)'
    $admJordan = & $adUser 'adm-jordan' 'Jordan Lindqvist (admin)'
    $svcBackup = & $adUser 'svc-backup' 'Backup service' 'OU=Service Accounts,OU=Fernquill'
    $member = { param([string] $Group, $Who, [string] $Class = 'user') [ordered]@{ Group = $Group; Name = $Who.Name; SamAccountName = $Who.Sam; ObjectClass = $Class; DistinguishedName = $Who.Dn } }
    # Membership is read recursively, so Administrators lists the Domain Admins too.
    Write-DemoAd 'ad-03-privileged-groups' @(
        (& $member 'Domain Admins' $administrator), (& $member 'Domain Admins' $admAvery), (& $member 'Domain Admins' $admJordan)
        (& $member 'Administrators' $administrator), (& $member 'Administrators' $admAvery), (& $member 'Administrators' $admJordan)
        (& $member 'Backup Operators' $svcBackup)
    )
    Write-DemoAd 'ad-03-privileged-groups-summary' @(foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators', 'Print Operators', 'Backup Operators', 'DnsAdmins', 'Group Policy Creator Owners') { [ordered]@{ Group = $g; FoundName = $g; State = 'read' } })
    Write-DemoAd 'ad-03-nested-privileged-groups' @([ordered]@{ Group = 'Administrators'; NestedGroup = 'Domain Admins' }, [ordered]@{ Group = 'Administrators'; NestedGroup = 'Enterprise Admins' })
    $adminRow = { param($Who, [bool] $Enabled, [double] $PasswordDays, [bool] $Spn, [bool] $NotDelegated, [bool] $Protected, [bool] $NeverExpires, [double] $LogonDays)
        [ordered]@{ SamAccountName = $Who.Sam; Name = $Who.Name; Enabled = $Enabled; PasswordLastSet = & $adAgo $PasswordDays; PasswordAgeDays = [int]$PasswordDays; HasSpn = $Spn; AccountNotDelegated = $NotDelegated; InProtectedUsers = $Protected; HasMailbox = $false; LastLogon = $(if ($LogonDays -ge 0) { & $adAgo $LogonDays } else { $null }); PasswordNeverExpires = $NeverExpires; SmartcardRequired = $false }
    }
    # adminCount=1: everyone a protected group holds now or held once, krbtgt included.
    Write-DemoAd 'ad-03-admin-accounts' @(
        (& $adminRow $administrator $false 812 $false $false $false $false 640)
        (& $adminRow ([ordered]@{ Sam = 'krbtgt'; Name = 'krbtgt'; Dn = "CN=krbtgt,CN=Users,$adDn" }) $false 121 $true $false $false $false -1)
        (& $adminRow $admAvery $true 64 $false $true $true $false 0.3)
        (& $adminRow $admJordan $true 133 $false $true $true $false 2.1)
        (& $adminRow $svcBackup $true 1095 $false $false $false $true 0.1)
    )
    Write-DemoAd 'ad-04-builtin-accounts' ([ordered]@{
            KrbtgtPasswordLastSet = & $adAgo 121; KrbtgtPasswordAgeDays = 121; KrbtgtUserAccountControl = 514
            BuiltinAdministratorEnabled = $false; BuiltinAdministratorName = 'Administrator'; BuiltinAdministratorLastLogon = & $adAgo 640; BuiltinAdministratorPasswordAgeDays = 812
            GuestEnabled = $false
        })
    # Unconstrained delegation on the domain controllers only, as Windows sets it; the file server delegates to one service.
    Write-DemoAd 'ad-05-delegation' @(
        [ordered]@{ Name = 'DC01'; ObjectClass = 'computer'; OperatingSystem = 'Windows Server 2022 Standard'; IsDomainController = $true; Unconstrained = $true; ConstrainedTargets = 0; ResourceBased = $false }
        [ordered]@{ Name = 'DC02'; ObjectClass = 'computer'; OperatingSystem = 'Windows Server 2022 Standard'; IsDomainController = $true; Unconstrained = $true; ConstrainedTargets = 0; ResourceBased = $false }
        [ordered]@{ Name = 'FS01'; ObjectClass = 'computer'; OperatingSystem = 'Windows Server 2022 Standard'; IsDomainController = $false; Unconstrained = $false; ConstrainedTargets = 2; ResourceBased = $false }
    )
    Write-DemoAd 'ad-05-kerberoastable' @([ordered]@{ SamAccountName = 'svc-sql'; Enabled = $true; Spns = 2; PasswordAgeDays = 1462; SupportedEncryptionTypes = 0; AesOnly = $false; Privileged = $false })
    Write-DemoAd 'ad-05-asrep-roastable' @()
    Write-DemoAd 'ad-05-service-accounts-summary' ([ordered]@{ GroupManagedServiceAccounts = 3 })

    # Computers: the two domain controllers, four member servers and the workstations. Windows LAPS on all but a
    # few; the old desktops Entra also has as stale are not seen for months here either.
    $computers = [System.Collections.Generic.List[object]]::new()
    $computer = { param([string] $Name, [string] $Os, [bool] $Dc, [double] $LogonDays, [bool] $Laps)
        $stale = $LogonDays -gt 90
        [ordered]@{ Name = $Name; OperatingSystem = $Os; IsServer = ($Os -match 'Server'); IsDomainController = $Dc; LastLogon = $adCollected.AddDays(-$LogonDays).ToString('o'); Stale = $stale; WindowsLaps = $Laps; LegacyLaps = $false }
    }
    $computers.Add((& $computer 'DC01' 'Windows Server 2022 Standard' $true 0.1 $false))
    $computers.Add((& $computer 'DC02' 'Windows Server 2022 Standard' $true 0.1 $false))
    foreach ($s in @('FS01', 'APP01', 'SQL01', 'PRINT01')) { $computers.Add((& $computer $s $(if ($s -eq 'PRINT01') { 'Windows Server 2019 Standard' } else { 'Windows Server 2022 Standard' }) $false (0.2 + $adRnd.NextDouble()) $true)) }
    # The workstations are the Windows devices Entra has, under the same names: none is in the domain alone.
    $i = 0
    foreach ($d in @($entraDevices | Where-Object { $_.OperatingSystem -eq 'Windows' })) {
        $i++
        $logon = $(if ($d.Stale) { 120 + $adRnd.Next(200) } else { $adRnd.NextDouble() * 12 })
        $computers.Add((& $computer $d.DisplayName $(if ([string]$d.OperatingSystemVersion -like '10.0.1*') { 'Windows 10 Enterprise' } else { 'Windows 11 Enterprise' }) $false $logon ($i % 47 -ne 0)))
    }
    Write-DemoAd 'ad-06-computers' @($computers)
    $activeWindows = @($computers | Where-Object { -not $_.IsDomainController -and -not $_.Stale -and $_.OperatingSystem -match 'Windows' })
    Write-DemoAd 'ad-06-computers-summary' ([ordered]@{
            EnabledComputers = $computers.Count; ActiveWindowsNonDc = $activeWindows.Count; ActiveWindowsWorkstations = @($activeWindows | Where-Object { -not $_.IsServer }).Count
            WindowsLaps = @($activeWindows | Where-Object { $_.WindowsLaps }).Count; LegacyLaps = 0
            ByOperatingSystem = @($computers | Group-Object { $_.OperatingSystem } | Sort-Object Count -Descending | ForEach-Object { [ordered]@{ Name = $_.Name; Count = $_.Count } })
            StaleComputers = @($computers | Where-Object { $_.Stale }).Count; WindowsLapsSchema = $true; LegacyLapsSchema = $false
        })

    # Users: the synced workforce, the administrators' separate accounts, the service accounts and the built-ins.
    # Leavers are disabled the day they go, so no enabled account is stale.
    $never = @(
        [ordered]@{ SamAccountName = 'MSOL_3f2a1b9c0d4e'; PasswordLastSet = & $adAgo 410 }
        [ordered]@{ SamAccountName = 'svc-backup'; PasswordLastSet = & $adAgo 1095 }
    )
    $adEnabled = $synced + 2 + 5
    Write-DemoAd 'ad-07-users-summary' ([ordered]@{ Users = $adEnabled + 31; Enabled = $adEnabled; Disabled = 31; StaleEnabled = 0; PasswordNeverExpiresEnabledHumans = $never.Count; StaleDays = 90 })
    Write-DemoAd 'ad-07-password-never-expires' $never
    Write-DemoAd 'ad-07-stale-users' @()

    $gpo = { param([string] $Name, [string] $Id, [string[]] $LinkedTo, [double] $CreatedDays, [double] $ModifiedDays, [int] $UserVersion, [int] $ComputerVersion)
        [ordered]@{ Name = $Name; Id = $Id; Status = 'AllSettingsEnabled'; Created = & $adAgo $CreatedDays; Modified = & $adAgo $ModifiedDays; Links = $LinkedTo.Count; LinkedTo = ($LinkedTo -join ' | '); HasCpassword = $false; UserVersion = $UserVersion; ComputerVersion = $ComputerVersion }
    }
    $gpoRows = @(
        (& $gpo 'Default Domain Policy' '31b2f340-016d-11d2-945f-00c04fb984f9' @("$adDomain/") 2400 400 0 14)
        (& $gpo 'Default Domain Controllers Policy' '6ac1786c-016f-11d2-945f-00c04fb984f9' @("$adDomain/Domain Controllers") 2400 900 0 6)
        (& $gpo 'Fernquill - Workstation baseline' '0b7e3c51-2a94-4d6f-9e18-5c2d7a40f611' @("$adDomain/Fernquill/Workstations") 1300 45 2 31)
        (& $gpo 'Fernquill - Server baseline' '0b7e3c51-2a94-4d6f-9e18-5c2d7a40f612' @("$adDomain/Fernquill/Servers") 1300 80 0 19)
        (& $gpo 'Fernquill - Drive maps (old)' '0b7e3c51-2a94-4d6f-9e18-5c2d7a40f613' @() 1900 1100 7 0)
    )
    Write-DemoAd 'ad-08-gpos' $gpoRows
    Write-DemoAd 'ad-08-gpos-summary' ([ordered]@{ Gpos = $gpoRows.Count; Linked = @($gpoRows | Where-Object { $_.Links -gt 0 }).Count; SysvolScanned = $true; WithStoredPassword = 0 })
    Write-DemoAd 'ad-09-adcs' ([ordered]@{ EnrollmentServices = @([ordered]@{ Name = 'Fernquill-CA01'; Host = "ca01.$adDomain"; Templates = 4 }); Present = $true })
    $template = { param([string] $Name, [bool] $Subject, [bool] $ClientAuth) [ordered]@{ Name = $Name; Published = $true; EnrolleeSuppliesSubject = $Subject; ClientAuthentication = $ClientAuth; ManagerApprovalRequired = $false; AuthorizedSignaturesRequired = $false; AnyPurpose = $false; Esc1Candidate = $false } }
    Write-DemoAd 'ad-09-adcs-templates' @((& $template 'User' $false $true), (& $template 'Machine' $false $true), (& $template 'DomainController' $false $true), (& $template 'WebServer' $true $false))
    # Windows Hello for Business through cloud Kerberos trust; no Seamless SSO, so no AZUREADSSOACC account.
    Write-DemoAd 'ad-10-entra-accounts' ([ordered]@{ LookedUpBy = 'filter'; SeamlessSsoPresent = $false; SeamlessSsoKeyAgeDays = $null; CloudKerberosTrustPresent = $true })
    # The account of cloud Kerberos trust, krbtgt_AzureAD, stays in the domain.
    Write-Demo '01-krbtgt-azuread-synced' @()
    # Defender for Identity watches both domain controllers, and none of its health issues is open.
    Write-Demo '13-mdi-health-issues' @()
    Write-Demo '13-mdi-sensors' @(foreach ($n in 1, 2) { [ordered]@{ Id = "sensor-$n"; DisplayName = "DC0$n"; DomainName = $adDomain; SensorType = 'domainControllerIntegrated'; Version = '2.251.18800.1'; DeploymentStatus = 'upToDate'; ServiceStatus = 'running'; HealthStatus = 'healthy'; OpenHealthIssuesCount = 0 } })
}

$collectors = @('Entra', 'SignIns', 'Intune', 'Defender', 'Exchange', 'Purview', 'SharePoint', 'Teams', 'PowerBI', 'PowerPlatform')
$started = $AsOf.AddMinutes(-23)
Write-Demo 'collection' @{
    product = 'TenantKeep Posture'; moduleVersion = '0.9.0'; collectors = $collectors; tenantId = $tenantId; account = "posture-run@$domain"; authType = 'Delegated'
    timestampUtc = $started.ToString('o'); completedUtc = $AsOf.ToString('o'); graphApiVersions = @('v1.0', 'beta'); staleDays = 90; errorCount = 0; errors = @(); files = @($written)
    modules = @{ 'Microsoft.Graph.Authentication' = '2.36.1'; ExchangeOnlineManagement = '3.9.2'; 'PnP.PowerShell' = '3.1.0'; MicrosoftTeams = '7.5.0' }
    powerShell = '7.5.4'; os = 'Demo'; timings = [ordered]@{ Entra = @{ seconds = 312; steps = 41 }; SignIns = @{ seconds = 95; steps = 1 }; Intune = @{ seconds = 248; steps = 33 }; Defender = @{ seconds = 61; steps = 7 }; Exchange = @{ seconds = 304; steps = 38 }; Purview = @{ seconds = 133; steps = 10 }; SharePoint = @{ seconds = 120; steps = 6 }; Teams = @{ seconds = 44; steps = 8 } }
}
# The client folder: the profile the wizard would write after discovery and its questions, and one accepted risk.
$profileDoc = [ordered]@{
    version = 1; tenantId = $tenantId; clientName = 'Fernquill Engineering'
    licenses = @('E5', 'P1', 'P2', 'Intune', 'MDO1', 'MDO2', 'MDE1', 'MDE2', 'MDI', 'MDCA', 'IP1', 'Purview', 'Copilot', 'SAM')
    platforms = @('windows', 'macOS', 'iOS', 'android'); identityModel = $(if ($Hybrid) { 'hybrid-connect' } else { 'cloud-only' }); byod = 'mam'; externalCollaboration = 'governed'; copilot = 'pilot'; azure = 'none'
    thirdParty = [ordered]@{ email = 'none'; edr = 'none'; mfa = 'none'; mdm = 'none'; macMdm = 'none'; siem = 'Microsoft Sentinel'; backup = 'Microsoft 365 Backup'; swg = 'none'; ztna = 'none'; cspm = 'none'; training = 'none' }
    frameworks = @('nist-csf-2', 'cisa-scuba'); audience = 'technical'; cadence = 'quarterly'
    thresholds = [ordered]@{ maxPermanentGlobalAdmins = 2; staleDeviceDays = 90; inactiveGuestDays = 90; namePattern = '^CA-\d{3}-'; minPasswordlessCapablePct = 60; minCompliancePct = 90; maxHybridJoinedPct = 10; minAutopilotPct = 80 }
    breakGlass = @("breakglass01@$initial", "breakglass02@$initial")
    partnerDomains = @('harrowgate-steel.example', 'tarnside-survey.example')
    operations = [ordered]@{ breakGlassTestedUtc = $AsOf.AddDays(-52).ToString('o'); messageCenterOwner = 'IT team (Avery Holloway)'; siemConnected = $true; backupTestedUtc = $AsOf.AddDays(-30).ToString('o') }
    attestations = [ordered]@{ copilotSettingsReviewedUtc = $AsOf.AddDays(-20).ToString('o') }
    createdUtc = $AsOf.AddDays(-90).ToString('o'); updatedUtc = $started.ToString('o')
}
[System.IO.File]::WriteAllText((Join-Path $clientPath 'profile.json'), (ConvertTo-Json -InputObject $profileDoc -Depth 6), $utf8)
$exceptionsDoc = @{ exceptions = @([ordered]@{ check = 'EM-015'; object = $null; justification = 'MTA-STS waits for the DNS provider move in the first quarter.'; owner = 'Jordan Lindqvist'; approver = 'Avery Holloway'; expires = $AsOf.AddDays(120).ToString('yyyy-MM-dd'); recordedUtc = $AsOf.AddDays(-14).ToString('o') }) }
[System.IO.File]::WriteAllText((Join-Path $clientPath 'exceptions.json'), (ConvertTo-Json -InputObject $exceptionsDoc -Depth 6), $utf8)
$runJson = @{ tenantId = $tenantId; client = $clientPath; startedUtc = $started.ToString('o'); planned = $collectors; skipped = $(if ($Hybrid) { @{ Azure = 'not part of the demo tenant' } } else { @{ Azure = 'not part of the demo tenant'; ActiveDirectory = 'cloud-only tenant' } }); runAs = @{ account = "posture-run@$domain"; roles = @('Global Reader', 'SharePoint Administrator'); checkedUtc = $started.ToString('o'); coverage = @($collectors | ForEach-Object { @{ collector = $_; status = 'full'; detail = 'every step this account can read' } }) } }
[System.IO.File]::WriteAllText((Join-Path $root 'logs' 'run.json'), (ConvertTo-Json -InputObject $runJson -Depth 6), $utf8)
[System.IO.File]::WriteAllText((Join-Path $root 'errors' 'errors.jsonl'), '', $utf8)
# The Active Directory files came in through Import-PostureEvidence, which records each import for Run Health.
if ($Hybrid) {
    $imports = @([ordered]@{ kind = 'ad'; label = 'Active Directory'; source = '~/tenantkeep/clients/fernquill/hybrid'; importedUtc = $started.AddMinutes(-2).ToString('o'); checked = 'sha256'; collector = 'Get-ADBaseline.ps1'; collectedUtc = $adCollected.ToString('o'); account = 'adm-avery'; files = @($adWritten); unchanged = @(); tenantCheck = "matched: $domain is a verified domain of the tenant" })
    [System.IO.File]::WriteAllText((Join-Path $root 'logs' 'imports.json'), (ConvertTo-Json -InputObject $imports -Depth 6), $utf8)
}
[pscustomobject]@{ Path = $root; Evidence = $ev; Client = $clientPath; Files = $written.Count; Users = $users.Count; Devices = $fleet.Count; AsOf = $AsOf }
