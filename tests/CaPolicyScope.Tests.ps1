# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Whom, what and when a Conditional Access policy applies to, before a check counts it: each case is a tenant with the
# policies written out here, taken from the contradiction audit of 2026-11-30.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture {
        $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' }
        $script:ScopeCatalog = Import-PostureCheckCatalog; $script:ScopeBaselines = @{}
    }
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-cascope-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    $script:Bg1 = '11111111-1111-1111-1111-111111111111'; $script:Bg2 = '11111111-1111-1111-1111-111111111112'
    $script:SyncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
    $script:FourteenRoles = [ordered]@{
        '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'; '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'; 'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Authentication Administrator'
        'b0f54661-2d74-4c50-afa3-1ec803f12efe' = 'Billing Administrator'; '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'; 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
        '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'; '729827e3-9c14-49f7-bb1b-9608f156bbb8' = 'Helpdesk Administrator'; '966707d0-3269-4727-9be2-8c3a10f19b9d' = 'Password Administrator'
        '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'; 'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'; '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
        'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'; 'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
    }
    $script:AllGuests = @{ guestOrExternalUserTypes = 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider'; externalTenants = @{ membershipKind = 'all' } }

    # One policy, for all users and all resources with nobody left out, changed by the block (named apart from the
    # callers' own $Change, which the block would otherwise find in its place).
    $script:NewPolicy = {
        param([string] $Name, [scriptblock] $PolicyEdit)
        $p = [ordered]@{
            id = "t-$($Name -replace '[^a-z0-9]', '-')"; displayName = $Name; state = 'enabled'; createdDateTime = '2026-06-01T09:00:00Z'; modifiedDateTime = '2026-06-01T09:00:00Z'
            conditions = [ordered]@{
                authenticationFlows = $null
                users = [ordered]@{ includeUsers = @('All'); excludeUsers = @(); includeGroups = @(); excludeGroups = @(); includeRoles = @(); excludeRoles = @(); includeGuestsOrExternalUsers = $null; excludeGuestsOrExternalUsers = $null }
                applications = [ordered]@{ includeApplications = @('All'); excludeApplications = @(); includeUserActions = @() }
                clientAppTypes = @('all'); platforms = $null; locations = $null; signInRiskLevels = @(); userRiskLevels = @(); devices = $null
            }
            grantControls = [ordered]@{ operator = 'OR'; builtInControls = @('mfa'); customAuthenticationFactors = @(); termsOfUse = @() }
            sessionControls = $null
        }
        if ($PolicyEdit) { & $PolicyEdit $p }
        $p
    }
    # A snapshot holding these policies and no others, with the fourteen roles' names. -GroupScope adds rows.
    $script:NewSnapshot = {
        param([object[]] $Policies, [object[]] $GroupScope = @(), [hashtable] $Names = @{}, [object[]] $NamedLocations = @())
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
        # The licences are the profile's alone here (the judge names them): the sample's subscription list goes.
        Remove-Item -LiteralPath (Join-Path $dir '01-subscribed-skus.json')
        ConvertTo-Json -InputObject @($Policies) -Depth 20 | Set-Content -LiteralPath (Join-Path $dir 'policies.json')
        $resolved = Get-Content -Raw -LiteralPath (Join-Path $dir 'resolved-names.json') | ConvertFrom-Json -AsHashtable
        foreach ($id in $script:FourteenRoles.Keys) { $resolved[$id] = @{ displayName = $script:FourteenRoles[$id]; type = 'role'; deleted = $false } }
        foreach ($id in $Names.Keys) { $resolved[$id] = $Names[$id] }
        $resolved | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $dir 'resolved-names.json')
        if ($GroupScope.Count) {
            $scope = @(Get-Content -Raw -LiteralPath (Join-Path $dir 'group-scope.json') | ConvertFrom-Json -AsHashtable -NoEnumerate) + $GroupScope
            ConvertTo-Json -InputObject @($scope) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir 'group-scope.json')
        }
        if ($NamedLocations.Count) { ConvertTo-Json -InputObject @($NamedLocations) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir 'named-locations.json') }
        # The experience domain answers only for a run the Entra or Intune collector was part of.
        '{ "Present": true }' | Set-Content -LiteralPath (Join-Path $dir '01-company-branding.json')
        $dir
    }
    # The catalog's results by check id, for the Conditional Access domain unless another is named.
    $script:Judge = {
        param([string] $Dir, [string[]] $BreakGlass = @(), [string] $Domain = 'ca', [string] $Baseline = 'standard', [string[]] $Licenses = @('P1', 'P2', 'Intune', 'E5', 'WorkloadID', 'MDCA'))
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $Dir; Bg = $BreakGlass; Dom = $Domain; Base = $Baseline; Lic = $Licenses } {
            param($Dir, $Bg, $Dom, $Base, $Lic)
            $org = Import-PostureProfile
            if ($Bg.Count) { $org.breakGlass = @($Bg) }
            # The engine reads the licences only from a profile that is there (present); without them, and with no
            # subscription list in the folder, a check that needs a licence has no answer (decided 2026-12-04).
            $org.present = $true; $org.licenses = @($Lic)
            if (-not $script:ScopeBaselines.ContainsKey($Base)) { $script:ScopeBaselines[$Base] = Import-PostureBaseline -Baseline $Base }
            $run = Invoke-PostureCheckEvaluation -Catalog $script:ScopeCatalog -Baseline $script:ScopeBaselines[$Base] -OrgProfile $org -Exception @() -Evidence $Dir -Domain $Dom -Entitlement (Get-PostureEntitlement -Evidence $Dir)
            $by = @{}; foreach ($r in $run.results) { $by[[string]$r.id] = $r }
            $by
        }
    }
    $script:StatusOf = { param([string] $Id, [object[]] $Policies, [string] $Baseline = 'standard') (& $script:Judge (& $script:NewSnapshot $Policies) @() 'ca' $Baseline)[$Id].status }
    $script:Phish = [ordered]@{ id = '00000000-0000-0000-0000-000000000004'; displayName = 'Phishing-resistant MFA' }
    $script:HashOf = { param([string[]] $Ids) [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes((@($Ids | Sort-Object) -join "`n")))).ToLowerInvariant() }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'CA-002 and CA-032: a policy for every sign-in of every user' {
    BeforeAll { $script:Narrowings = @{
            risk       = { param($p) $p.conditions.signInRiskLevels = @('high') }
            userRisk   = { param($p) $p.conditions.userRiskLevels = @('high') }
            platform   = { param($p) $p.conditions.platforms = @{ includePlatforms = @('iOS'); excludePlatforms = @() } }
            notPlatform = { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('linux') } }
            location   = { param($p) $p.conditions.locations = @{ includeLocations = @('55555555-5555-5555-5555-555555555599'); excludeLocations = @() } }
            country    = { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('55555555-5555-5555-5555-555555555599') } }
            browser    = { param($p) $p.conditions.clientAppTypes = @('browser') }
            device     = { param($p) $p.conditions.devices = @{ deviceFilter = @{ mode = 'include'; rule = 'device.isCompliant -ne True' } } }
            flow       = { param($p) $p.conditions.authenticationFlows = @{ transferMethods = 'deviceCodeFlow' } }
            app        = { param($p) $p.conditions.applications.excludeApplications = @('00000002-0000-0ff1-ce00-000000000000') }
            appFilter  = { param($p) $p.conditions.applications.applicationFilter = @{ mode = 'exclude'; rule = 'CustomSecurityAttribute.A_b -eq "c"' } }
            guests     = { param($p) $p.conditions.users.excludeGuestsOrExternalUsers = $script:AllGuests }
        } }

    It 'does not count a policy narrowed by <_>' -ForEach 'risk', 'userRisk', 'platform', 'notPlatform', 'location', 'country', 'browser', 'device', 'flow', 'app', 'appFilter', 'guests' {
        $change = $script:Narrowings[$_]
        $mfa = & $script:NewPolicy 'mfa' $change
        & $script:StatusOf 'CA-002' @($mfa) | Should -Be 'fail'
        $phish = & $script:NewPolicy 'phish' { param($p) & $change $p; $p.grantControls.builtInControls = @(); $p.grantControls.authenticationStrength = $script:Phish }
        & $script:StatusOf 'CA-032' @($phish) | Should -Be 'fail'
    }

    It 'counts the shapes Microsoft describes' {
        & $script:StatusOf 'CA-002' @(& $script:NewPolicy 'plain') | Should -Be 'pass'
        # Both modern client types, which is every client that can answer MFA; every platform; the sync account's role;
        # the trusted networks (which CA-008 judges); the two apps Microsoft says may have to be left out.
        $p = & $script:NewPolicy 'allowed' {
            param($p)
            $p.conditions.clientAppTypes = @('browser', 'mobileAppsAndDesktopClients'); $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @() }
            $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') }
            $p.conditions.users.excludeRoles = @($script:SyncRole); $p.conditions.users.excludeUsers = @($script:Bg1)
            $p.conditions.applications.excludeApplications = @('00000012-0000-0000-c000-000000000000', '45a330b1-b1ec-4cc1-9161-9f03992aa49f')
        }
        & $script:StatusOf 'CA-002' @($p) | Should -Be 'pass'
        & $script:StatusOf 'CA-002' @($p) 'cisa-scuba' | Should -Be 'fail' -Because 'ScubaGear fails a policy that leaves out a role or an app nobody listed'
    }

    It 'takes policies together by platform and by client app, and names what they leave open' {
        $mfa = { param([string] $Name, [string[]] $Platforms, [hashtable] $Grant = @{}) & $script:NewPolicy $Name { param($p) $p.conditions.platforms = @{ includePlatforms = $Platforms; excludePlatforms = @() }; foreach ($k in $Grant.Keys) { $p.grantControls[$k] = $Grant[$k] } } }
        $blockOthers = { param([string[]] $Known) & $script:NewPolicy 'block others' { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = $Known }; $p.grantControls.builtInControls = @('block') } }
        $known = 'android', 'iOS', 'windows', 'macOS'
        $each = @($known | ForEach-Object { & $mfa "MFA $_" @($_) })
        & $script:StatusOf 'CA-002' @($each + @(& $blockOthers $known)) | Should -Be 'pass'
        # Windows and macOS: MFA and a device; phones: MFA and app protection; the rest blocked.
        $desk = & $mfa 'desktops' @('windows', 'macOS') @{ operator = 'AND'; builtInControls = @('mfa', 'compliantDevice') }
        $phone = & $mfa 'phones' @('android', 'iOS') @{ operator = 'AND'; builtInControls = @('mfa', 'compliantApplication') }
        & $script:StatusOf 'CA-002' @($desk, $phone, (& $blockOthers $known)) | Should -Be 'pass'
        $browser = & $script:NewPolicy 'browser' { param($p) $p.conditions.clientAppTypes = @('browser') }
        $apps = & $script:NewPolicy 'apps' { param($p) $p.conditions.clientAppTypes = @('mobileAppsAndDesktopClients') }
        & $script:StatusOf 'CA-002' @($browser, $apps) | Should -Be 'pass'
        # A gap is named.
        $r = (& $script:Judge (& $script:NewSnapshot $each))['CA-002']
        $r.status | Should -Be 'fail'
        ($r.affected | ForEach-Object { $_.detail }) -join ' ' | Should -Match 'Linux'
        $r = (& $script:Judge (& $script:NewSnapshot @($desk, (& $blockOthers $known))))['CA-002']
        $r.status | Should -Be 'fail'
        ($r.affected | ForEach-Object { $_.detail }) -join ' ' | Should -Match 'Android.*iOS|iOS.*Android'
        & $script:StatusOf 'CA-002' @($browser, (& $mfa 'MFA Windows' @('windows'))) | Should -Be 'fail'
        # Each has to ask for MFA: offered beside app protection it is a choice.
        & $script:StatusOf 'CA-002' @($desk, (& $mfa 'phones' @('android', 'iOS') @{ operator = 'OR'; builtInControls = @('mfa', 'compliantApplication') }), (& $blockOthers $known)) | Should -Be 'fail'
        # A block alone asks nobody for MFA, and one that leaves people out blocks only the others.
        & $script:StatusOf 'CA-002' @(& $blockOthers @()) | Should -Be 'fail'
        $leaky = & $script:NewPolicy 'block others' { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('android', 'iOS', 'windows', 'macOS') }; $p.conditions.users.excludeGroups = @('22222222-2222-2222-2222-222222222202'); $p.grantControls.builtInControls = @('block') }
        & $script:StatusOf 'CA-002' @($each + @($leaky)) | Should -Be 'fail'
        # A block that leaves out any location leaves the rest of its platforms open there, trusted or not: nothing judges
        # a block's exclusion as CA-008 does that of an MFA policy.
        foreach ($place in 'AllTrusted', '55555555-5555-5555-5555-555555555501') {
            $there = & $script:NewPolicy 'block others' { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('android', 'iOS', 'windows', 'macOS') }; $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @($place) }; $p.grantControls.builtInControls = @('block') }
            $by = & $script:Judge (& $script:NewSnapshot @($each + @($there)))
            $by['CA-002'].status | Should -Be 'fail' -Because $place
            ($by['CA-002'].affected | ForEach-Object { $_.detail }) -join ' ' | Should -Match 'Linux.*blocks the rest but leaves out some locations'
            $strongEach = @($known | ForEach-Object { & $mfa "strong $_" @($_) @{ builtInControls = @(); authenticationStrength = $script:Phish } })
            foreach ($id in 'CA-032', 'CA-003') { & $script:StatusOf $id @($strongEach + @($there)) | Should -Be 'fail' -Because $id }
        }
        # CA-032 and CA-003 the same way.
        $strong = @{ builtInControls = @(); authenticationStrength = $script:Phish }
        $phish = @($known | ForEach-Object { & $mfa "strong $_" @($_) $strong }) + @(& $blockOthers $known)
        & $script:StatusOf 'CA-032' $phish | Should -Be 'pass'
        & $script:StatusOf 'CA-003' $phish | Should -Be 'pass'
        & $script:StatusOf 'CA-032' @($each + @(& $blockOthers $known)) | Should -Be 'fail'
        $admins = @(foreach ($c in 'browser', 'mobileAppsAndDesktopClients') { & $script:NewPolicy "admins $c" { param($p) $p.conditions.clientAppTypes = @($c); $p.conditions.users.includeUsers = @(); $p.conditions.users.includeRoles = @($script:FourteenRoles.Keys); $p.grantControls.builtInControls = @(); $p.grantControls.authenticationStrength = $script:Phish } })
        & $script:StatusOf 'CA-003' $admins | Should -Be 'pass'
        $r = (& $script:Judge (& $script:NewSnapshot @($admins[0])))['CA-003']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'mobile apps and desktop clients'
    }

    It 'reads the older guest shape, and a guest policy that leaves out apps or people holds nobody' {
        $noGuests = & $script:NewPolicy 'members' { param($p) $p.conditions.users.excludeUsers = @('GuestsOrExternalUsers') }
        $guests = { param([scriptblock] $Edit) & $script:NewPolicy 'guests' { param($p) $p.conditions.users.includeUsers = @('GuestsOrExternalUsers'); if ($Edit) { & $Edit $p } } }
        & $script:StatusOf 'CA-002' @($noGuests) | Should -Be 'fail'
        & $script:StatusOf 'CA-002' @($noGuests, (& $guests $null)) | Should -Be 'pass'
        & $script:StatusOf 'CA-002' @($noGuests, (& $guests { param($p) $p.conditions.applications.excludeApplications = @('00000002-0000-0ff1-ce00-000000000000') })) | Should -Be 'fail'
        & $script:StatusOf 'CA-002' @($noGuests, (& $guests { param($p) $p.conditions.users.excludeUsers = @('someone') })) | Should -Be 'fail'
        & $script:StatusOf 'CA-002' @($noGuests, (& $guests { param($p) $p.conditions.users.excludeRoles = @('729827e3-9c14-49f7-bb1b-9608f156bbb8') })) | Should -Be 'fail'
        $legacy = & $script:NewPolicy 'legacy' { param($p) $p.conditions.clientAppTypes = @('exchangeActiveSync', 'other'); $p.grantControls.builtInControls = @('block'); $p.conditions.users.excludeUsers = @('GuestsOrExternalUsers') }
        & $script:StatusOf 'CA-001' @($legacy) | Should -Be 'fail'
    }

    It 'under CISA takes a group as break-glass only when it is small and known' {
        $gid = '22222222-2222-2222-2222-2222222222aa'
        $p = & $script:NewPolicy 'grouped' { param($p) $p.conditions.users.excludeGroups = @($gid) }
        $names = @{ $gid = @{ displayName = 'Break-glass accounts'; type = 'group'; deleted = $false } }
        $strict = { param([object] $Scope, [string[]] $Bg) (& $script:Judge (& $script:NewSnapshot @($p) @($Scope) $names) $Bg 'ca' 'cisa-scuba')['CA-002'].status }
        $bg = 'breakglass01@contoso.example', 'breakglass02@contoso.example'
        & $strict @{ groupId = $gid; memberCount = 2; memberHash = (& $script:HashOf @($script:Bg1, $script:Bg2)) } $bg | Should -Be 'pass'
        & $strict @{ groupId = $gid; memberCount = 10; memberHash = 'x' } ($bg + 'Break-glass accounts') | Should -Be 'pass'
        & $strict @{ groupId = $gid; memberCount = 11; memberHash = 'x' } ($bg + 'Break-glass accounts') | Should -Be 'fail'
        & $strict @{ groupId = $gid; memberCount = $null; memberHash = $null; error = $true } ($bg + 'Break-glass accounts') | Should -Be 'fail'
        & $strict @{ groupId = $gid; memberCount = 3; memberHash = 'x' } $bg | Should -Be 'fail'
        & $strict @{ groupId = $gid; memberCount = 3; memberHash = 'x' } @() | Should -Be 'pass' -Because 'the profile names nobody, and the group is small and reads as break-glass'
        & $strict @{ groupId = $gid; memberCount = 400; memberHash = 'x' } @() | Should -Be 'fail'
        (& $script:Judge (& $script:NewSnapshot @($p) @(@{ groupId = $gid; memberCount = 400; memberHash = 'x' }) $names) @())['CA-002'].status | Should -Be 'pass' -Because 'outside CISA the name is taken as before'
    }

    It 'lets guests, or an app, be left out of one policy when another asks the same of them' {
        $noGuests = & $script:NewPolicy 'members' { param($p) $p.conditions.users.excludeGuestsOrExternalUsers = $script:AllGuests }
        $guests = & $script:NewPolicy 'guests' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGuestsOrExternalUsers = $script:AllGuests }
        $someGuests = & $script:NewPolicy 'some guests' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest'; externalTenants = @{ membershipKind = 'all' } } }
        & $script:StatusOf 'CA-002' @($noGuests, $guests) | Should -Be 'pass'
        & $script:StatusOf 'CA-002' @($noGuests, $someGuests) | Should -Be 'fail'
        & $script:StatusOf 'CA-032' @($noGuests, $guests) | Should -Be 'fail'
        $noApp = & $script:NewPolicy 'not exchange' { param($p) $p.conditions.applications.excludeApplications = @('00000002-0000-0ff1-ce00-000000000000') }
        $app = & $script:NewPolicy 'exchange' { param($p) $p.conditions.applications.includeApplications = @('00000002-0000-0ff1-ce00-000000000000') }
        & $script:StatusOf 'CA-002' @($noApp, $app) | Should -Be 'pass'
    }

    It 'takes the dedicated group Microsoft advises for the emergency accounts as theirs, once its members are them' {
        $gid = '22222222-2222-2222-2222-2222222222aa'
        $names = @{ $gid = @{ displayName = 'EmergencyAccess'; type = 'group'; deleted = $false } }
        $scope = { param([string[]] $Ids) @{ groupId = $gid; memberCount = $Ids.Count; memberHash = (& $script:HashOf $Ids); hashAlgorithm = 'x' } }
        $p = & $script:NewPolicy 'grouped' { param($p) $p.conditions.users.excludeGroups = @($gid) }
        $bg = 'breakglass01@contoso.example', 'breakglass02@contoso.example'
        (& $script:Judge (& $script:NewSnapshot @($p) @(& $scope @($script:Bg1, $script:Bg2)) $names) $bg)['CA-002'].status | Should -Be 'pass'
        (& $script:Judge (& $script:NewSnapshot @($p) @(& $scope @($script:Bg1, $script:Bg2, 'another')) $names) $bg)['CA-002'].status | Should -Be 'fail'
    }
}

Describe 'CA-003, CA-009, CA-004, CA-005, CA-001' {
    It 'CA-003 counts only a policy for every sign-in that leaves out nobody but break-glass' {
        $admin = { param([scriptblock] $Change) & $script:NewPolicy 'admins' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeRoles = @($script:FourteenRoles.Keys); $p.grantControls.builtInControls = @(); $p.grantControls.authenticationStrength = $script:Phish; if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-003' @(& $admin $null) | Should -Be 'pass'
        & $script:StatusOf 'CA-003' @(& $admin { param($p) $p.conditions.users.excludeGroups = @('22222222-2222-2222-2222-222222222202') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-003' @(& $admin { param($p) $p.conditions.signInRiskLevels = @('high') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-003' @(& $admin { param($p) $p.conditions.platforms = @{ includePlatforms = @('iOS'); excludePlatforms = @() } }) | Should -Be 'fail'
    }

    It 'CA-004 counts no risk policy that leaves out a location, a trusted one included (<_>)' -ForEach 'AllTrusted', '55555555-5555-5555-5555-555555555501' {
        $place = $_
        $out = { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @($place) } }
        $signIn = { param([scriptblock] $Change) & $script:NewPolicy 'sign-in risk' { param($p) $p.conditions.signInRiskLevels = @('high'); if ($Change) { & $Change $p } } }
        $user = { param([scriptblock] $Change) & $script:NewPolicy 'user risk' { param($p) $p.conditions.userRiskLevels = @('high'); $p.grantControls.builtInControls = @('riskRemediation'); if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-004' @((& $signIn $null), (& $user $null)) | Should -Be 'pass'
        foreach ($set in @((& $signIn $out), (& $user $null)), @((& $signIn $null), (& $user $out))) {
            $r = (& $script:Judge (& $script:NewSnapshot $set))['CA-004']
            $r.status | Should -Be 'fail'
            $r.affected.Count | Should -Be 1
            $r.affected[0].detail | Should -Match 'leaves out some locations'
        }
        $blockSignIn = & $signIn { param($p) $p.grantControls.builtInControls = @('block'); & $out $p }
        $blockUser = & $user { param($p) $p.grantControls.builtInControls = @('block') }
        & $script:StatusOf 'CA-004' @($blockSignIn, $blockUser) 'cisa-scuba' | Should -Be 'fail'
    }

    It 'CA-001 lists no policy when it passes' {
        $legacy = { param([scriptblock] $Change) & $script:NewPolicy 'legacy' { param($p) $p.conditions.clientAppTypes = @('exchangeActiveSync', 'other'); $p.grantControls.builtInControls = @('block'); if ($Change) { & $Change $p } } }
        $second = & $legacy { param($p) $p.id = 't-second'; $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } }
        $r = (& $script:Judge (& $script:NewSnapshot @((& $legacy $null), $second)))['CA-001']
        $r.status | Should -Be 'pass'
        @($r.affected | Where-Object { $_ }).Count | Should -Be 0
    }

    It 'CA-009 asks for every administrator role, all resources and at most a day' {
        $admin = { param([scriptblock] $Change) & $script:NewPolicy 'sessions' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeRoles = @($script:FourteenRoles.Keys); $p.sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 4; frequencyInterval = 'timeBased' }; persistentBrowser = @{ isEnabled = $true; mode = 'never' } }; if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-009' @(& $admin $null) | Should -Be 'pass'
        & $script:StatusOf 'CA-009' @(& $admin { param($p) $p.conditions.users.includeRoles = @('62e90394-69f5-4237-9190-012177145e10') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-009' @(& $admin { param($p) $p.conditions.applications.includeApplications = @('Office365') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-009' @(& $admin { param($p) $p.sessionControls.signInFrequency.type = 'days'; $p.sessionControls.signInFrequency.value = 90 }) | Should -Be 'fail'
        & $script:StatusOf 'CA-009' @(& $admin { param($p) $p.conditions.users.includeUsers = @('All'); $p.conditions.users.includeRoles = @() }) | Should -Be 'pass'
        & $script:StatusOf 'CA-009' @(& $admin { param($p) $p.conditions.devices = @{ deviceFilter = @{ mode = 'include'; rule = 'device.isCompliant -ne True' } } }) | Should -Be 'fail'
        foreach ($place in 'AllTrusted', '55555555-5555-5555-5555-555555555501') {
            & $script:StatusOf 'CA-009' @(& $admin { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @($place) } }) | Should -Be 'fail' -Because $place
        }
        # A day is the limit whatever the tenant holds (decided 2026-11-30). No licences at all is not a case here: the
        # profile was not read for them before 2026-12-04, and since then a check that needs P1 has no answer without.
        foreach ($licenses in @('P1', 'P2'), @('P1')) {
            (& $script:Judge (& $script:NewSnapshot @(& $admin { param($p) $p.sessionControls.signInFrequency.value = 24 })) @() 'ca' 'standard' $licenses)['CA-009'].status | Should -Be 'pass'
        }
        & $script:StatusOf 'CA-009' @(& $admin { param($p) $p.sessionControls.signInFrequency.value = 25 }) | Should -Be 'fail'
    }

    It 'CA-004 asks for all users, all resources, the high level and one risk a policy on both halves' {
        $signIn = & $script:NewPolicy 'sign-in risk' { param($p) $p.conditions.signInRiskLevels = @('high', 'medium') }
        $user = { param([scriptblock] $Change) & $script:NewPolicy 'user risk' { param($p) $p.conditions.userRiskLevels = @('high'); $p.grantControls.builtInControls = @('mfa', 'passwordChange'); $p.grantControls.operator = 'AND'; if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-004' @($signIn, (& $user $null)) | Should -Be 'pass'
        # Microsoft's present recommendation (2026-10-08): Require risk remediation.
        & $script:StatusOf 'CA-004' @($signIn, (& $user { param($p) $p.grantControls.builtInControls = @('riskRemediation') })) | Should -Be 'pass'
        & $script:StatusOf 'CA-004' @($signIn, (& $user { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('g-pilot') })) | Should -Be 'fail'
        & $script:StatusOf 'CA-004' @($signIn, (& $user { param($p) $p.conditions.applications.includeApplications = @('Office365') })) | Should -Be 'fail'
        & $script:StatusOf 'CA-004' @($signIn, (& $user { param($p) $p.conditions.userRiskLevels = @('low') })) | Should -Be 'fail'
        $both = & $user { param($p) $p.conditions.signInRiskLevels = @('high') }
        & $script:StatusOf 'CA-004' @($both) | Should -Be 'fail' -Because 'it acts on neither risk alone, which CA-020 says'
        $oneApp = & $script:NewPolicy 'sign-in risk, one app' { param($p) $p.conditions.signInRiskLevels = @('high'); $p.conditions.applications.includeApplications = @('Office365') }
        & $script:StatusOf 'CA-004' @($oneApp, (& $user $null)) | Should -Be 'fail'
    }

    It 'CA-005 asks for the device, not for the device or something else, and no platform left out' {
        $device = { param([scriptblock] $Change) & $script:NewPolicy 'device' { param($p) $p.conditions.applications.includeApplications = @('Office365'); $p.grantControls.builtInControls = @('compliantDevice'); if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-005' @(& $device $null) | Should -Be 'pass'
        & $script:StatusOf 'CA-005' @(& $device { param($p) $p.grantControls.builtInControls = @('compliantDevice', 'domainJoinedDevice') }) | Should -Be 'pass'
        & $script:StatusOf 'CA-005' @(& $device { param($p) $p.grantControls.builtInControls = @('mfa', 'compliantDevice') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-005' @(& $device { param($p) $p.grantControls.builtInControls = @('mfa', 'compliantDevice'); $p.grantControls.operator = 'AND' }) | Should -Be 'pass'
        & $script:StatusOf 'CA-005' @(& $device { param($p) $p.grantControls.builtInControls = @('mfa', 'compliantDevice'); $p.grantControls.operator = $null }) | Should -Be 'notEvaluated'
        & $script:StatusOf 'CA-005' @(& $device { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('windows') } }) | Should -Be 'fail'
    }

    It 'CA-001 does not count a block that leaves out a role, the guests, an app or more people than the limit' {
        $legacy = { param([scriptblock] $Change) & $script:NewPolicy 'legacy' { param($p) $p.conditions.clientAppTypes = @('exchangeActiveSync', 'other'); $p.grantControls.builtInControls = @('block'); if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-001' @(& $legacy $null) | Should -Be 'pass'
        & $script:StatusOf 'CA-001' @(& $legacy { param($p) $p.conditions.users.excludeUsers = @('a1', 'a2') }) | Should -Be 'pass' -Because 'Microsoft lets the accounts that still need it be left out'
        & $script:StatusOf 'CA-001' @(& $legacy { param($p) $p.conditions.users.excludeUsers = @(1..26 | ForEach-Object { "a$_" }) }) | Should -Be 'fail'
        & $script:StatusOf 'CA-001' @(& $legacy { param($p) $p.conditions.users.excludeRoles = @('729827e3-9c14-49f7-bb1b-9608f156bbb8') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-001' @(& $legacy { param($p) $p.conditions.users.excludeGuestsOrExternalUsers = $script:AllGuests }) | Should -Be 'fail'
        & $script:StatusOf 'CA-001' @(& $legacy { param($p) $p.conditions.applications.excludeApplications = @('00000002-0000-0ff1-ce00-000000000000') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-001' @(& $legacy { param($p) $p.conditions.platforms = @{ includePlatforms = @('iOS'); excludePlatforms = @() } }) | Should -Be 'fail'
        & $script:StatusOf 'CA-001' @(& $legacy { param($p) $p.conditions.users.excludeUsers = @('a1') }) 'cisa-scuba' | Should -Be 'fail'
        foreach ($place in 'AllTrusted', '55555555-5555-5555-5555-555555555501') {
            $r = (& $script:Judge (& $script:NewSnapshot @(& $legacy { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @($place) } })))['CA-001']
            $r.status | Should -Be 'fail' -Because $place
            ($r.affected | ForEach-Object { $_.detail }) -join ' ' | Should -Match 'leaves out some locations'
        }
    }
}

Describe 'CA-016 to CA-029' {
    It 'CA-016 and CA-018 ask for all resources, every client, network and platform' {
        $flow = { param([scriptblock] $Change) & $script:NewPolicy 'flows' { param($p) $p.conditions.authenticationFlows = @{ transferMethods = 'deviceCodeFlow,authenticationTransfer' }; $p.grantControls.builtInControls = @('block'); if ($Change) { & $Change $p } } }
        foreach ($id in 'CA-016', 'CA-018') {
            & $script:StatusOf $id @(& $flow $null) | Should -Be 'pass'
            & $script:StatusOf $id @(& $flow { param($p) $p.conditions.applications.includeApplications = @('Office365') }) | Should -Be 'fail'
            & $script:StatusOf $id @(& $flow { param($p) $p.conditions.clientAppTypes = @('browser') }) | Should -Be 'fail'
            & $script:StatusOf $id @(& $flow { param($p) $p.conditions.locations = @{ includeLocations = @('55555555-5555-5555-5555-555555555599'); excludeLocations = @() } }) | Should -Be 'fail'
            & $script:StatusOf $id @(& $flow { param($p) $p.conditions.platforms = @{ includePlatforms = @('iOS'); excludePlatforms = @() } }) | Should -Be 'fail'
        }
        & $script:StatusOf 'CA-016' @(& $flow { param($p) $p.conditions.users.excludeGroups = @('22222222-2222-2222-2222-222222222201') }) | Should -Be 'pass' -Because 'Microsoft lets the users who need it be left out'
        $by = & $script:Judge (& $script:NewSnapshot @(& $flow { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } }))
        foreach ($id in 'CA-016', 'CA-018') {
            $by[$id].status | Should -Be 'fail'
            $by[$id].affected[0].detail | Should -Match 'leaves out some locations'
        }
    }

    It 'CA-016 counts the one location exception Microsoft''s page gives: Android devices in a specific network' {
        # "block device code flow everywhere except for Android devices in a specific network location" (2026-03-24).
        $rooms = @{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; id = '55555555-5555-5555-5555-5555555555a1'; displayName = 'Meeting rooms'; isTrusted = $false; ipRanges = @() }
        $country = @{ '@odata.type' = '#microsoft.graph.countryNamedLocation'; id = '55555555-5555-5555-5555-5555555555a2'; displayName = 'Sweden'; countriesAndRegions = @('SE') }
        $flow = { param([string] $Name, [string[]] $In, [string[]] $Not, [string[]] $Places) & $script:NewPolicy $Name { param($p) $p.conditions.authenticationFlows = @{ transferMethods = 'deviceCodeFlow' }; $p.grantControls.builtInControls = @('block'); if ($In) { $p.conditions.platforms = @{ includePlatforms = $In; excludePlatforms = @($Not | Where-Object { $_ }) } }; if ($Places) { $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = $Places } } } }
        $of = { param([object[]] $Set) (& $script:Judge (& $script:NewSnapshot $Set -NamedLocations @($rooms, $country)))['CA-016'].status }
        $rest = & $flow 'all but Android' @('all') @('android')
        & $of @($rest) | Should -Be 'fail' -Because 'Android is left open everywhere'
        & $of @($rest, (& $flow 'Android' @('android') @() @($rooms.id))) | Should -Be 'pass'
        & $of @($rest, (& $flow 'Android' @('android') @() @('AllTrusted'))) | Should -Be 'fail'
        & $of @($rest, (& $flow 'Android' @('android') @() @($country.id))) | Should -Be 'fail' -Because 'a country is not a specific network'
        & $of @($rest, (& $flow 'Android' @('android') @() @('55555555-5555-5555-5555-5555555555ff'))) | Should -Be 'fail' -Because 'the snapshot does not have that location'
        & $of @($rest, (& $flow 'Android and iOS' @('android', 'iOS') @() @($rooms.id))) | Should -Be 'fail' -Because 'the page names Android alone'
        & $of @((& $flow 'every platform' @('all') @() @($rooms.id))) | Should -Be 'fail'
        & $of @((& $flow 'no platform condition' @() @() @($rooms.id))) | Should -Be 'fail'
    }

    It 'CA-040 asks for a session control that does more than watch, and gates on the licence' {
        $mcas = { param([string] $Type, [scriptblock] $Change) & $script:NewPolicy 'app control' { param($p) $p.grantControls = $null; $p.conditions.applications.includeApplications = @('Office365'); $p.sessionControls = @{ cloudAppSecurity = @{ isEnabled = $true; cloudAppSecurityType = $Type } }; if ($Change) { & $Change $p } } }
        $of = { param($Policy, [string[]] $Lic = @('P1', 'MDCA')) (& $script:Judge (& $script:NewSnapshot @($Policy)) @() 'ca' 'standard' $Lic)['CA-040'] }
        foreach ($type in 'mcasConfigured', 'blockDownloads') { (& $of (& $mcas $type)).status | Should -Be 'pass' }
        $r = & $of (& $mcas 'monitorOnly')
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'only watches'
        (& $of (& $mcas 'unknownFutureValue')).status | Should -Be 'notEvaluated'
        (& $of (& $mcas 'mcasConfigured' { param($p) $p.sessionControls.cloudAppSecurity.Remove('cloudAppSecurityType') })).status | Should -Be 'notEvaluated'
        (& $of (& $mcas 'blockDownloads' { param($p) $p.state = 'enabledForReportingButNotEnforced' })).status | Should -Be 'fail'
        (& $of (& $mcas 'blockDownloads' { param($p) $p.sessionControls.cloudAppSecurity.isEnabled = $false })).status | Should -Be 'fail'
        (& $of (& $mcas 'blockDownloads' { param($p) $p.conditions.applications.includeApplications = @('None') })).status | Should -Be 'fail'
        (& $of (& $script:NewPolicy 'plain')).status | Should -Be 'fail'
        # The profile is read for the licences now that the judge marks it present: a tenant known not to hold
        # Defender for Cloud Apps is not applicable for the licence (the engine's gate, decided 2026-12-01), and one
        # whose licences are not known has no answer (2026-12-04).
        $held = & $of (& $script:NewPolicy 'plain') @('P1', 'P2')
        $held.status | Should -Be 'notApplicable' -Because 'the tenant does not hold Defender for Cloud Apps'
        $held.reason | Should -Be 'Requires MDCA.'
        $unknown = & $of (& $script:NewPolicy 'plain') @()
        $unknown.status | Should -Be 'notEvaluated' -Because 'the profile does not say'
        $unknown.reason | Should -BeLike 'Licences not known: *'
        (& $of (& $script:NewPolicy 'plain') @('MDCA')).status | Should -Be 'notApplicable' -Because 'a session policy needs Conditional Access'
    }

    It 'CA-040 reads the licences from the subscriptions when the profile names none, as the engine''s licence gate does' {
        # The profile is there and names no licence: the engine reads what the tenant holds from 01-subscribed-skus,
        # and the provider has to read the same source, or it says it does not know of a licence the gate has seen.
        $plan = { param([string[]] $Plans) @(foreach ($n in $Plans) { [ordered]@{ servicePlanId = [guid]::NewGuid().ToString(); servicePlanName = $n; provisioningStatus = 'Success'; appliesTo = 'User' } }) }
        $sku = { param([string] $Part, [string[]] $Plans) [ordered]@{ skuPartNumber = $Part; skuId = [guid]::NewGuid().ToString(); capabilityStatus = 'Enabled'; consumedUnits = 1; prepaidUnits = [ordered]@{ enabled = 10; suspended = 0; warning = 0 }; servicePlans = @(& $plan $Plans) } }
        $judge = {
            param($Policy, $Skus)
            $dir = & $script:NewSnapshot @($Policy)
            if ($null -ne $Skus) { ConvertTo-Json -InputObject @($Skus) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir '01-subscribed-skus.json') }
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            (& $script:Judge $dir @() 'ca' 'standard' @())['CA-040']
        }
        $ems = & $sku 'EMSPREMIUM' @('AAD_PREMIUM', 'AAD_PREMIUM_P2', 'INTUNE_A', 'ADALLOM_S_STANDALONE')
        $session = & $script:NewPolicy 'app control' { param($p) $p.grantControls = $null; $p.conditions.applications.includeApplications = @('Office365'); $p.sessionControls = @{ cloudAppSecurity = @{ isEnabled = $true; cloudAppSecurityType = 'blockDownloads' } } }
        $r = & $judge (& $script:NewPolicy 'plain') @($ems)
        $r.status | Should -Be 'fail' -Because 'the subscriptions carry Defender for Cloud Apps and no enabled policy uses session control'
        $r.reason | Should -Not -Match 'not known'
        (& $judge $session @($ems)).status | Should -Be 'pass'
        # Defender for Cloud Apps alone in the subscriptions, without Entra ID P1: no Conditional Access to route through.
        # The part number is one the report knows (INTUNE_A), so no suite carrying P1 can hide behind it.
        $alone = & $judge (& $script:NewPolicy 'plain') @(& $sku 'INTUNE_A' @('ADALLOM_S_STANDALONE'))
        $alone.status | Should -Be 'notApplicable'
        $alone.reason | Should -Match 'without Entra ID P1'
        # A part number the report does not know may be a suite that carries P1 under a name of its own (the suite
        # tokens are in cannotShow), so P1 is not known to be missing and the check is judged.
        $unknownPart = & $judge (& $script:NewPolicy 'plain') @(& $sku 'ADALLOM_STANDALONE' @('ADALLOM_S_STANDALONE'))
        $unknownPart.status | Should -Be 'fail'
        # Subscriptions without it: the gate says the tenant does not hold it.
        $none = & $judge (& $script:NewPolicy 'plain') @(& $sku 'AAD_PREMIUM' @('AAD_PREMIUM'))
        $none.status | Should -Be 'notApplicable'
        $none.reason | Should -Be 'Requires MDCA.'
        # Neither the profile nor a subscription list: no answer, never a fail.
        (& $judge (& $script:NewPolicy 'plain') $null).status | Should -Be 'notEvaluated'
    }

    It 'CA-040 takes a licence the subscriptions cannot show (a plan under a suffixed name) as not known, as the engine''s licence gate does' {
        # A plan carried with a suffix (AAD_PREMIUM_GOV beside AAD_PREMIUM) is in Get-PostureHeldLicence's cannotShow:
        # the tenant may hold the feature under a name the report does not list. The gate does not gate on it, and
        # the provider must not read it as missing either. The part number (INTUNE_A) implies neither feature.
        $plan = { param([string[]] $Plans) @(foreach ($n in $Plans) { [ordered]@{ servicePlanId = [guid]::NewGuid().ToString(); servicePlanName = $n; provisioningStatus = 'Success'; appliesTo = 'User' } }) }
        $sku = { param([string] $Part, [string[]] $Plans) [ordered]@{ skuPartNumber = $Part; skuId = [guid]::NewGuid().ToString(); capabilityStatus = 'Enabled'; consumedUnits = 1; prepaidUnits = [ordered]@{ enabled = 10; suspended = 0; warning = 0 }; servicePlans = @(& $plan $Plans) } }
        $judge = {
            param($Policy, $Skus)
            $dir = & $script:NewSnapshot @($Policy)
            ConvertTo-Json -InputObject @($Skus) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir '01-subscribed-skus.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            (& $script:Judge $dir @() 'ca' 'standard' @())['CA-040']
        }
        $session = & $script:NewPolicy 'app control' { param($p) $p.grantControls = $null; $p.conditions.applications.includeApplications = @('Office365'); $p.sessionControls = @{ cloudAppSecurity = @{ isEnabled = $true; cloudAppSecurityType = 'blockDownloads' } } }
        # Entra ID P1 under a suffixed plan, Defender for Cloud Apps held: P1 is not known to be missing, so the
        # session policy is judged.
        $p1Unsaid = & $sku 'INTUNE_A' @('AAD_PREMIUM_GOV', 'ADALLOM_S_STANDALONE')
        $r = & $judge $session @($p1Unsaid)
        $r.status | Should -Be 'pass' -Because 'an enabled policy routes sessions through Defender for Cloud Apps and blocks downloads'
        $r = & $judge (& $script:NewPolicy 'plain') @($p1Unsaid)
        $r.status | Should -Not -Be 'notApplicable' -Because 'the subscriptions cannot show that the tenant lacks Entra ID P1'
        $r.status | Should -Be 'fail'
        # Defender for Cloud Apps under a suffixed plan, no session policy: whether the tenant holds it is not known.
        $r = & $judge (& $script:NewPolicy 'plain') @(& $sku 'INTUNE_A' @('AAD_PREMIUM', 'ADALLOM_S_STANDALONE_GOV'))
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Not -Be 'Requires MDCA.'
        $r.reason | Should -Match 'cannot show whether the tenant holds Defender for Cloud Apps'
    }

    It 'CA-040 from the provider alone: the profile''s licences when it names some, else the subscriptions read whole, else not known' {
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = (& $script:NewSnapshot @(& $script:NewPolicy 'plain')); Skus = (Join-Path $script:Sample '01-subscribed-skus.json') } {
            param($Dir, $Skus)
            $org = Import-PostureProfile; $org.present = $true
            $f = Get-PostureCaFact -Evidence $Dir -OrgProfile $org -Thresholds @{}
            $f.facts.appControlPolicies | Should -Be 0
            $f.notEvaluated['CA-040'] | Should -Be 'No enabled policy uses session control, and neither the profile nor the subscription list (01-subscribed-skus.json) says whether the tenant holds Defender for Cloud Apps. Name the licences in the profile.'
            Copy-Item -LiteralPath $Skus -Destination $Dir
            Clear-PostureEvidenceCache -Confirm:$false
            $f = Get-PostureCaFact -Evidence $Dir -OrgProfile $org -Thresholds @{}
            $f.notEvaluated.Contains('CA-040') | Should -BeFalse -Because 'the sample subscriptions carry ADALLOM_S_STANDALONE and Entra ID P1'
            $f.notApplicable.Contains('CA-040') | Should -BeFalse
            # A profile that names licences is read before the subscriptions, as the engine reads it.
            $org.licenses = @('P1')
            (Get-PostureCaFact -Evidence $Dir -OrgProfile $org -Thresholds @{}).notEvaluated['CA-040'] | Should -Be 'Requires MDCA.'
        }
    }

    It 'CA-017 under CISA asks for the managed device, not the device or MFA' {
        $register = { param([string[]] $Controls, [string] $Operator = 'OR', [string[]] $Groups = @()) & $script:NewPolicy 'register' { param($p) $p.conditions.applications.includeApplications = @(); $p.conditions.applications.includeUserActions = @('urn:user:registersecurityinfo'); $p.grantControls.builtInControls = $Controls; $p.grantControls.operator = $Operator; $p.conditions.users.excludeGroups = $Groups } }
        & $script:StatusOf 'CA-017' @(& $register @('compliantDevice', 'domainJoinedDevice')) 'cisa-scuba' | Should -Be 'pass'
        & $script:StatusOf 'CA-017' @(& $register @('mfa', 'compliantDevice')) 'cisa-scuba' | Should -Be 'fail'
        & $script:StatusOf 'CA-017' @(& $register @('mfa', 'compliantDevice')) | Should -Be 'pass'
        & $script:StatusOf 'CA-017' @(& $register @('compliantDevice') 'OR' @('22222222-2222-2222-2222-222222222202')) 'cisa-scuba' | Should -Be 'fail'
    }

    It 'CA-021 asks for all users and all resources' {
        $block = { param([scriptblock] $Change) & $script:NewPolicy 'platforms' { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('windows', 'iOS') }; $p.grantControls.builtInControls = @('block'); if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-021' @(& $block $null) | Should -Be 'pass'
        & $script:StatusOf 'CA-021' @(& $block { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('g') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-021' @(& $block { param($p) $p.conditions.applications.includeApplications = @('Office365') }) | Should -Be 'fail'
        $r = (& $script:Judge (& $script:NewSnapshot @(& $block { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } })))['CA-021']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'leaves out some locations'
    }

    It 'CA-022 asks for all users and all resources, and UX-007 does not fail what it asks for' {
        $unmanaged = { param([scriptblock] $Change) & $script:NewPolicy 'unmanaged' { param($p) $p.conditions.devices = @{ deviceFilter = @{ mode = 'include'; rule = 'device.trustType -ne "ServerAD" -or device.isCompliant -ne True' } }; $p.grantControls = $null; $p.sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 1; frequencyInterval = 'timeBased' }; persistentBrowser = @{ isEnabled = $true; mode = 'never' } }; if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-022' @(& $unmanaged $null) | Should -Be 'pass'
        & $script:StatusOf 'CA-022' @(& $unmanaged { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('g') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-022' @(& $unmanaged { param($p) $p.conditions.applications.includeApplications = @('Office365') }) | Should -Be 'fail'
        foreach ($places in @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') }, @{ includeLocations = @('All'); excludeLocations = @('55555555-5555-5555-5555-555555555501') }, @{ includeLocations = @('55555555-5555-5555-5555-555555555501'); excludeLocations = @() }) {
            & $script:StatusOf 'CA-022' @(& $unmanaged { param($p) $p.conditions.locations = $places }) | Should -Be 'fail'
        }
        & $script:StatusOf 'CA-022' @(& $unmanaged { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @() } }) | Should -Be 'pass'
        (& $script:Judge (& $script:NewSnapshot @(& $unmanaged $null)) @() 'experience')['UX-007'].status | Should -Be 'pass' -Because 'it is Microsoft''s template for unmanaged devices, and CA-022 asks for it'
        (& $script:Judge (& $script:NewSnapshot @(& $unmanaged { param($p) $p.conditions.devices = $null })) @() 'experience')['UX-007'].status | Should -Be 'fail'
        (& $script:Judge (& $script:NewSnapshot @(& $unmanaged { param($p) $p.conditions.devices = $null; $p.conditions.platforms = @{ includePlatforms = @('iOS'); excludePlatforms = @() } })) @() 'experience')['UX-007'].status | Should -Be 'pass'
    }

    It 'CA-025 asks for every kind of guest and all resources' {
        $session = { param([scriptblock] $Change) & $script:NewPolicy 'guest session' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGuestsOrExternalUsers = $script:AllGuests; $p.sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 12 } }; if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-025' @(& $session $null) | Should -Be 'pass'
        foreach ($places in @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') }, @{ includeLocations = @('All'); excludeLocations = @('55555555-5555-5555-5555-555555555501') }, @{ includeLocations = @('55555555-5555-5555-5555-555555555501'); excludeLocations = @() }) {
            & $script:StatusOf 'CA-025' @(& $session { param($p) $p.conditions.locations = $places }) | Should -Be 'fail'
        }
        & $script:StatusOf 'CA-025' @(& $session { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @() } }) | Should -Be 'pass'
        $one = & $session { param($p) $p.displayName = 'one'; $p.conditions.users.includeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest'; externalTenants = @{ membershipKind = 'all' } } }
        $rest = & $session { param($p) $p.displayName = 'rest'; $p.conditions.users.includeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'internalGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider'; externalTenants = @{ membershipKind = 'all' } } }
        & $script:StatusOf 'CA-025' @($one) | Should -Be 'fail'
        & $script:StatusOf 'CA-025' @($one, $rest) | Should -Be 'pass'
        & $script:StatusOf 'CA-025' @(& $session { param($p) $p.conditions.users.includeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = $script:AllGuests.guestOrExternalUserTypes; externalTenants = @{ membershipKind = 'enumerated'; members = @('x') } } }) | Should -Be 'fail'
        & $script:StatusOf 'CA-025' @(& $session { param($p) $p.conditions.applications.includeApplications = @('Office365') }) | Should -Be 'fail'
    }

    It 'CA-029 asks for all users, Office 365 or everything, and no platform left out' {
        $protect = { param([scriptblock] $Change) & $script:NewPolicy 'apps' { param($p) $p.conditions.applications.includeApplications = @('Office365'); $p.conditions.platforms = @{ includePlatforms = @('iOS', 'android'); excludePlatforms = @() }; $p.grantControls.builtInControls = @('compliantApplication'); if ($Change) { & $Change $p } } }
        & $script:StatusOf 'CA-029' @(& $protect $null) | Should -Be 'pass'
        & $script:StatusOf 'CA-029' @(& $protect { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('pilot') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-029' @(& $protect { param($p) $p.conditions.applications.includeApplications = @('00000002-0000-0ff1-ce00-000000000000') }) | Should -Be 'fail'
        & $script:StatusOf 'CA-029' @(& $protect { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('iOS') } }) | Should -Be 'fail'
    }
}

Describe 'CA-019: the retired approved client app grant, and the step Microsoft documents away from it' {
    # Migrate approved client app (2026-05-29): policies that use "only" the retired grant move to "Require approved
    # client app or Require app protection policy". A policy on that step no longer needs the retired grant.
    BeforeAll {
        $script:Grant = { param([string] $Name, [hashtable] $GrantControls) & $script:NewPolicy $Name { param($p) $p.grantControls = $GrantControls }.GetNewClosure() }
        $script:RetiredCheck = { param([object[]] $Policies) (& $script:Judge (& $script:NewSnapshot $Policies))['CA-019'] }
    }

    It 'fails <Case>' -ForEach @(
        @{ Case = 'the retired grant alone'; Controls = @{ operator = 'OR'; builtInControls = @('approvedApplication') } }
        @{ Case = 'the retired grant alone, with no operator, which decides nothing'; Controls = @{ builtInControls = @('approvedApplication') } }
        @{ Case = 'the retired grant and app protection, both needed'; Controls = @{ operator = 'AND'; builtInControls = @('approvedApplication', 'compliantApplication') } }
        @{ Case = 'the retired grant and MFA, both needed'; Controls = @{ operator = 'AND'; builtInControls = @('mfa', 'approvedApplication') } }
        @{ Case = 'the retired grant or a compliant device, with no app protection to choose'; Controls = @{ operator = 'OR'; builtInControls = @('compliantDevice', 'approvedApplication') } }
        @{ Case = 'the retired grant beside a compliant device with no operator, which fails either way'; Controls = @{ builtInControls = @('compliantDevice', 'approvedApplication') } }
    ) {
        $r = & $script:RetiredCheck @(& $script:Grant 'phones' $Controls)
        $r.status | Should -Be 'fail'
        @($r.affected.id) | Should -Be @('t-phones')
    }

    It 'passes <Case>' -ForEach @(
        @{ Case = 'the retired grant or app protection, the step Microsoft documents'; Controls = @{ operator = 'OR'; builtInControls = @('approvedApplication', 'compliantApplication') }; State = 'enabled' }
        @{ Case = 'the retired grant, app protection or a compliant device'; Controls = @{ operator = 'OR'; builtInControls = @('compliantDevice', 'approvedApplication', 'compliantApplication') }; State = 'enabled' }
        @{ Case = 'the retired grant alone in a policy that is off'; Controls = @{ operator = 'OR'; builtInControls = @('approvedApplication') }; State = 'disabled' }
        @{ Case = 'the retired grant alone in a policy in report-only'; Controls = @{ operator = 'OR'; builtInControls = @('approvedApplication') }; State = 'enabledForReportingButNotEnforced' }
        @{ Case = 'app protection alone'; Controls = @{ operator = 'OR'; builtInControls = @('compliantApplication') }; State = 'enabled' }
    ) {
        $policy = & $script:Grant 'phones' $Controls
        $policy.state = $State
        $r = & $script:RetiredCheck @($policy)
        $r.status | Should -Be 'pass'
        @($r.affected).Count | Should -Be 0
    }

    It 'has no answer where the operator is <Case>, unless another policy fails' -ForEach @(
        @{ Case = 'not in the snapshot'; Controls = @{ builtInControls = @('approvedApplication', 'compliantApplication') } }
        @{ Case = 'null'; Controls = @{ operator = $null; builtInControls = @('approvedApplication', 'compliantApplication') } }
        @{ Case = 'neither AND nor OR'; Controls = @{ operator = 'unknownFutureValue'; builtInControls = @('approvedApplication', 'compliantApplication') } }
    ) {
        $unsaid = & $script:Grant 'unsaid' $Controls
        $r = & $script:RetiredCheck @($unsaid)
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match "1 enabled policy.*the grant's operator"
        $with = & $script:RetiredCheck @($unsaid, (& $script:Grant 'alone' @{ operator = 'OR'; builtInControls = @('approvedApplication') }))
        $with.status | Should -Be 'fail'
        @($with.affected.id) | Should -Be @('t-alone') -Because 'only the policy known to need the grant is named'
        (& $script:RetiredCheck @($unsaid, (& $script:Grant 'step' @{ operator = 'OR'; builtInControls = @('approvedApplication', 'compliantApplication') }))).status | Should -Be 'notEvaluated' -Because 'a policy on the step does not answer for the other'
    }

    It 'leaves the documented step to CA-029, which fails it' {
        $policy = & $script:NewPolicy 'phones' { param($p) $p.conditions.platforms = @{ includePlatforms = @('iOS', 'android'); excludePlatforms = @() }; $p.grantControls = @{ operator = 'OR'; builtInControls = @('approvedApplication', 'compliantApplication') } }
        $by = & $script:Judge (& $script:NewSnapshot @($policy))
        $by['CA-019'].status | Should -Be 'pass'
        $by['CA-029'].status | Should -Be 'fail'
    }
}

Describe 'Emergency accounts left out of every policy (CA-012, CA-034)' {
    BeforeAll {
        $script:Upns = 'breakglass01@contoso.example', 'breakglass02@contoso.example'
        $script:Out = { param([string] $Name, [scriptblock] $Change) & $script:NewPolicy $Name { param($p) $p.conditions.users.excludeUsers = @($script:Bg1, $script:Bg2); if ($Change) { & $Change $p } } }
        $script:Bg = {
            param([object[]] $Policies, [object[]] $Scope = @(), [hashtable] $Names = @{}, [object[]] $Roles, [string[]] $Named = $script:Upns)
            $dir = & $script:NewSnapshot $Policies $Scope $Names
            if ($null -ne $Roles) { ConvertTo-Json -InputObject @($Roles) -Depth 5 | Set-Content -LiteralPath (Join-Path $dir '04-role-assignments-active.json') }
            (& $script:Judge $dir $Named)['CA-012']
        }
        $script:Ga = '62e90394-69f5-4237-9190-012177145e10'; $script:Exo = '29232cdf-9323-42fd-ade2-1d097af3e4de'
        $script:HoldsGa = @(foreach ($i in 0, 1) { @{ Role = 'Global Administrator'; RoleDefinitionId = $script:Ga; AssignmentType = 'Assigned'; DirectoryScopeId = '/'; PrincipalType = 'user'; PrincipalId = @($script:Bg1, $script:Bg2)[$i]; PrincipalName = "BreakGlass-0$($i + 1)"; PrincipalUpn = $script:Upns[$i] } })
    }

    It 'fails a policy that asks the accounts for MFA, a device or a session, and not only one that blocks' {
        (& $script:Bg @(& $script:Out 'mfa')).status | Should -Be 'pass'
        (& $script:Bg @(& $script:NewPolicy 'mfa')).status | Should -Be 'fail'
        (& $script:Bg @(& $script:NewPolicy 'device' { param($p) $p.grantControls.builtInControls = @('compliantDevice') })).status | Should -Be 'fail'
        (& $script:Bg @(& $script:NewPolicy 'session' { param($p) $p.grantControls = $null; $p.sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 4 } } })).status | Should -Be 'fail'
        (& $script:Bg @(& $script:NewPolicy 'own' { param($p) $p.conditions.users.includeUsers = @($script:Bg1) })).status | Should -Be 'fail' -Because 'a policy of their own restricts their sign-in'
        (& $script:Bg @(& $script:NewPolicy 'report' { param($p) $p.state = 'enabledForReportingButNotEnforced' })).status | Should -Be 'pass' -Because 'report-only does not need the exclusion'
    }

    It 'asks for every account the profile names, not one of them' {
        $r = & $script:Bg @(& $script:NewPolicy 'one' { param($p) $p.conditions.users.excludeUsers = @($script:Bg1); $p.grantControls.builtInControls = @('block') }; & $script:Out 'other')
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'breakglass02@contoso.example'
    }

    It 'knows an account left out by id when the Entra collector kept its row and the snapshot has another name for it' {
        $dir = & $script:NewSnapshot @(& $script:Out 'mfa')
        $bg = 'bg1@contoso.onmicrosoft.example', 'bg2@contoso.onmicrosoft.example'
        (& $script:Judge $dir $bg)['CA-012'].status | Should -Be 'fail' -Because 'neither name is left out'
        ConvertTo-Json -InputObject @(@{ Id = $script:Bg1; UserPrincipalName = $bg[0]; DisplayName = 'x' }, @{ Id = $script:Bg2; UserPrincipalName = $bg[1]; DisplayName = 'y' }) | Set-Content -LiteralPath (Join-Path $dir '06-users-breakglass-candidates.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $by = & $script:Judge $dir $bg
        foreach ($id in 'CA-002', 'CA-012', 'CA-034') { $by[$id].status | Should -Be 'pass' -Because $id }
    }

    It 'says that a policy for a role reaches an account only eligible for it once that is activated' {
        $forGa = & $script:NewPolicy 'ga' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeRoles = @($script:Ga) }
        foreach ($case in @(@{ type = 'Eligible'; file = '04-role-assignments-pim-eligible' }, @{ type = 'Assigned'; file = '04-role-assignments-active' })) {
            $dir = & $script:NewSnapshot @($forGa)
            $rows = @($script:HoldsGa | ForEach-Object { $r = $_.Clone(); $r.AssignmentType = $case.type; $r })
            foreach ($f in '04-role-assignments-active', '04-role-assignments-pim-eligible') { ConvertTo-Json -InputObject @($(if ($f -eq $case.file) { $rows })) -Depth 5 | Set-Content -LiteralPath (Join-Path $dir "$f.json") }
            '{ "source": "pim" }' | Set-Content -LiteralPath (Join-Path $dir '04-role-assignments-summary.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $r = (& $script:Judge $dir $script:Upns)['CA-012']
            $r.status | Should -Be 'fail' -Because $r.reason
            if ($case.type -eq 'Eligible') { $r.affected[0].detail | Should -Match 'breakglass01@contoso\.example \(once it activates a role it is eligible for\)' }
            else { $r.affected[0].detail | Should -Not -Match 'activates' }
        }
    }

    It 'reads a group they are left out through, and has no answer when its members are not known' {
        $gid = '22222222-2222-2222-2222-2222222222aa'
        $names = @{ $gid = @{ displayName = 'EmergencyAccess'; type = 'group'; deleted = $false } }
        $p = & $script:NewPolicy 'grouped' { param($p) $p.conditions.users.excludeGroups = @($gid) }
        (& $script:Bg @($p) @(@{ groupId = $gid; memberCount = 2; memberHash = (& $script:HashOf @($script:Bg1, $script:Bg2)) }) $names).status | Should -Be 'pass'
        (& $script:Bg @($p) @(@{ groupId = $gid; memberCount = 1; memberHash = (& $script:HashOf @($script:Bg1)) }) $names).status | Should -Be 'fail'
        (& $script:Bg @($p) @(@{ groupId = $gid; memberCount = 0; memberHash = (& $script:HashOf @()) }) $names).status | Should -Be 'fail'
        $r = & $script:Bg @($p) @(@{ groupId = $gid; memberCount = 3; memberHash = (& $script:HashOf @($script:Bg1, $script:Bg2, 'x')) }) $names
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'EmergencyAccess'
        $members = @(@{ id = $script:Bg1; type = 'user' }, @{ id = $script:Bg2; type = 'user' }, @{ id = 'x'; type = 'user' })
        (& $script:Bg @($p) @(@{ groupId = $gid; memberCount = 3; memberHash = 'x'; members = $members }) $names).status | Should -Be 'pass'
    }

    It 'leaves out policies that cannot reach the accounts: workload identities, guests, other people by name, a user action' {
        $ok = & $script:Out 'mfa'
        $workload = & $script:NewPolicy 'workload' { param($p) $p.conditions.users.includeUsers = @('None'); $p.conditions.clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }; $p.grantControls.builtInControls = @('block') }
        $guests = & $script:NewPolicy 'guests' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGuestsOrExternalUsers = $script:AllGuests }
        $named = & $script:NewPolicy 'named' { param($p) $p.conditions.users.includeUsers = @('someone-else') }
        $action = & $script:NewPolicy 'action' { param($p) $p.conditions.applications.includeApplications = @(); $p.conditions.applications.includeUserActions = @('urn:user:registerdevice') }
        (& $script:Bg @($ok, $workload, $guests, $named, $action)).status | Should -Be 'pass'
        (& $script:Bg @($ok, (& $script:NewPolicy 'pilot' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('22222222-2222-2222-2222-222222222203') }))).status | Should -Be 'pass' -Because 'the group the policy is for has no members'
        $guestBlock = & $script:NewPolicy 'guest block' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGuestsOrExternalUsers = $script:AllGuests; $p.grantControls.builtInControls = @('block') }
        $pilotBlock = & $script:NewPolicy 'pilot block' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('22222222-2222-2222-2222-222222222203'); $p.grantControls.builtInControls = @('block') }
        (& $script:Bg @($ok, $guestBlock, $pilotBlock)).status | Should -Be 'pass' -Because 'a block for guests, or for a group without members, cannot reach them'
    }

    It 'has no answer where it is not known that a policy reaches them: a group it cannot see into, a role nobody read' {
        $ok = & $script:Out 'mfa'
        $staff = & $script:NewPolicy 'staff' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('22222222-2222-2222-2222-222222222202'); $p.grantControls.builtInControls = @('compliantDevice') }
        $r = & $script:Bg @($ok, $staff)
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'staff'
        (& $script:Bg @($ok, $staff, (& $script:NewPolicy 'everyone'))).status | Should -Be 'fail' -Because 'one policy is known to reach them'
        $staffBlock = & $script:NewPolicy 'staff block' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('22222222-2222-2222-2222-222222222202'); $p.grantControls.builtInControls = @('block') }
        (& $script:Bg @($ok, $staffBlock)).status | Should -Be 'notEvaluated'
        $exo = & $script:NewPolicy 'exchange admins' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeRoles = @($script:Exo) }
        $ga = & $script:NewPolicy 'global admins' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeRoles = @($script:Ga) }
        (& $script:Bg @($ok, $exo)).status | Should -Be 'notEvaluated' -Because 'nobody read who holds the role'
        (& $script:Bg @($ok, $exo) @() @{} $script:HoldsGa).status | Should -Be 'pass' -Because 'the accounts hold Global Administrator only'
        (& $script:Bg @($ok, $ga) @() @{} $script:HoldsGa).status | Should -Be 'fail'
        $throughGroup = $script:HoldsGa + @(@{ Role = 'Exchange Administrator'; RoleDefinitionId = $script:Exo; AssignmentType = 'Assigned'; DirectoryScopeId = '/'; PrincipalType = 'group'; PrincipalId = 'g1'; PrincipalName = 'Exchange admins'; PrincipalUpn = $null })
        (& $script:Bg @($ok, $exo) @() @{} $throughGroup).status | Should -Be 'notEvaluated' -Because 'the members of a group that holds the role were not read'
    }

    It 'counts a group the profile names beside the accounts as leaving them out, and knows a group of one that is none of them' {
        $gid = '22222222-2222-2222-2222-2222222222aa'
        $names = @{ $gid = @{ displayName = 'EmergencyAccess'; type = 'group'; deleted = $false } }
        $grouped = & $script:NewPolicy 'grouped' { param($p) $p.conditions.users.excludeGroups = @($gid) }
        $scope = @(@{ groupId = $gid; memberCount = 4; memberHash = 'x' })
        (& $script:Bg @($grouped) $scope $names).status | Should -Be 'notEvaluated'
        (& $script:Bg @($grouped) $scope $names $null ($script:Upns + 'EmergencyAccess')).status | Should -Be 'pass'
        (& $script:Bg @((& $script:Out 'by name'), $grouped) $scope $names $null ($script:Upns + 'EmergencyAccess')).status | Should -Be 'pass' -Because 'a policy that leaves the accounts out by name need not leave out the group'
        $one = @(@{ groupId = $gid; memberCount = 1; memberHash = (& $script:HashOf @('somebody-else')) })
        (& $script:Bg @($grouped) $one $names).status | Should -Be 'fail' -Because 'its one member is none of the accounts'
        (& $script:Bg @($grouped) $one $names $null ($script:Upns + 'EmergencyAccess')).status | Should -Be 'fail'
    }

    It 'takes accounts by their name when the profile names none, and says so' {
        $r = (& $script:Judge (& $script:NewSnapshot @(& $script:Out 'mfa')))['CA-012']
        $r.status | Should -Be 'pass'
        $r.reason | Should -Match 'profile names no break-glass account'
        (& $script:Judge (& $script:NewSnapshot @((& $script:Out 'mfa'), (& $script:NewPolicy 'device' { param($p) $p.grantControls.builtInControls = @('compliantDevice') }))))['CA-012'].status | Should -Be 'fail'
    }

    It 'CA-034 does not ask for a policy that includes the emergency accounts or the sync account' {
        $r = (& $script:Judge (& $script:NewSnapshot @(& $script:Out 'mfa')) $script:Upns)['CA-034']
        $r.status | Should -Be 'pass'
        $other = & $script:Out 'mfa' { param($p) $p.conditions.users.excludeUsers = @($script:Bg1, 'someone') }
        $r = (& $script:Judge (& $script:NewSnapshot @($other)) $script:Upns)['CA-034']
        $r.status | Should -Be 'fail'
        $r.affectedCount | Should -Be 1
    }
}
